// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"net/http"
	"testing"
	"time"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIdPOnly(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	t.Cleanup(func() { registry.Replace(nil) })
	_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (id, type, name, is_active, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, ?, 0, 0)", 904, auth.SAML, "saml-idp", true, `{"OrgID":3}`)
	require.NoError(t, err)
	samlUser := &user_model.User{ID: 970, LoginType: auth.SAML, LoginSource: 904}
	m := &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindUser, LocalID: 4, UserName: "user4"}
	require.NoError(t, slithub_scim_model.Insert(ctx, m))
	scimUser := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	local := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyIdPOnlyPassword, Value: true}})
	assert.True(t, Refused(ctx, samlUser, registry.KeyIdPOnlyPassword), "the org switch acts on its SAML users")
	assert.False(t, Refused(ctx, scimUser, registry.KeyIdPOnlyPassword), "no cascade: the SCIM user belongs to the instance")
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyIdPOnlyPassword, Value: true}})
	assert.True(t, Refused(ctx, scimUser, registry.KeyIdPOnlyPassword), "the instance switch acts on SCIM users")
	assert.False(t, Refused(ctx, samlUser, registry.KeyIdPOnlyPassword), "no cascade to the org source")
	assert.False(t, Refused(ctx, local, registry.KeyIdPOnlyPassword), "a local user is unaffected")
}

func TestAllowSessionSSOExpiry(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	u2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	require.NoError(t, err)
	sess := session.NewMockMemStore("sso")
	require.NoError(t, sess.Set(session.KeySlithubSSOUntil, time.Now().Add(time.Hour).Unix()))
	ok, err := AllowSession(req, sess, u2)
	require.NoError(t, err)
	assert.True(t, ok, "before the IdP end")
	id, _ := sess.Get(session.KeySlithubSessionID).(int64)
	require.NoError(t, sess.Set(session.KeySlithubSSOUntil, time.Now().Add(-time.Second).Unix()))
	ok, err = AllowSession(req, sess, u2)
	require.NoError(t, err)
	assert.False(t, ok, "after the IdP end the session is signed out")
	assert.Nil(t, sess.Get(session.KeyUID))
	row, err := slithub_signin_model.GetSession(t.Context(), id)
	require.NoError(t, err)
	assert.Nil(t, row, "the web session row is deleted")
}
