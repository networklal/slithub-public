// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	asymkey_model "gitea.dev/models/asymkey"
	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/slithub/grouprole"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/web/middleware"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const org3 = 3

// pick returns a non-administrator individual that is (or is not) a member of org.
func pick(t *testing.T, ctx context.Context, org int64, member bool) *user_model.User {
	for id := int64(2); id < 40; id++ {
		u, err := user_model.GetUserByID(ctx, id)
		if err != nil || u.IsAdmin || !u.IsIndividual() {
			continue
		}
		ok, err := grouprole.IsMember(ctx, u, org)
		require.NoError(t, err)
		if ok == member {
			return u
		}
	}
	t.Fatalf("no user with member=%v", member)
	return nil
}

func samlSource(t *testing.T, ctx context.Context, name string, orgID int64) int64 {
	_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, ?, 0, 0)",
		auth.SAML, name, true, false, fmt.Sprintf(`{"OrgID":%d}`, orgID))
	require.NoError(t, err)
	var id int64
	_, err = db.GetEngine(ctx).Table("login_source").Where("name = ?", name).Cols("id").Get(&id)
	require.NoError(t, err)
	return id
}

// link records the external link of user uid to source src, as a SAML sign-in does.
func link(t *testing.T, ctx context.Context, uid, src int64) {
	require.NoError(t, db.Insert(ctx, &user_model.ExternalLoginUser{ExternalID: fmt.Sprintf("ext-%d-%d", uid, src), UserID: uid, LoginSourceID: src}))
}

func TestRefuse(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	slithub_ssoenforce_model.ResetCache()
	member := pick(t, ctx, org3, true)
	outsider := pick(t, ctx, org3, false)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	src := samlSource(t, ctx, "s33-inst", 0)
	link(t, ctx, member.ID, src) // session keys count only while the link exists (contract X17 4.3)

	// no rows: nil, and the cached count answers without a query
	assert.Nil(t, Refuse(ctx, Request{Doer: member, OwnerID: org3}))
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, org3, admin.ID))
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(func() {
		_ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), org3)
		slithub_ssoenforce_model.ResetCache()
	})

	assert.Nil(t, Refuse(ctx, Request{Doer: admin, OwnerID: org3}), "an administrator is exempt")
	assert.Nil(t, Refuse(ctx, Request{Doer: outsider, OwnerID: org3}), "a non-member is not checked")

	sess := session.NewMockMemStore("a")
	r := Refuse(ctx, Request{Doer: member, OwnerID: org3, Session: sess})
	require.NotNil(t, r, "a web session without SSO keys is refused")
	assert.Equal(t, http.StatusForbidden, r.Code)
	assert.Contains(t, r.Message, "sso: rule sso_enforce")
	assert.Equal(t, setting.AppSubURL+"/org/org3/saml", r.Link)

	require.NoError(t, BeginSSO(ctx, sess, member, src, time.Time{}))
	assert.Nil(t, Refuse(ctx, Request{Doer: member, OwnerID: org3, Session: sess}), "keys of a serving source pass")
	require.NoError(t, sess.Set(session.KeySlithubSSOUntil, int64(timeutil.TimeStampNow())-1))
	assert.NotNil(t, Refuse(ctx, Request{Doer: member, OwnerID: org3, Session: sess}), "expired keys are refused")

	tok := map[string]any{middleware.ContextDataKeyAuthCredential: "access-token:991"}
	assert.NotNil(t, Refuse(ctx, Request{Doer: member, OwnerID: org3, Data: tok}), "an unauthorized token is refused")
	_, err := slithub_ssoenforce_model.InsertAuthorization(ctx, &slithub_ssoenforce_model.Authorization{OwnerID: org3, UserID: member.ID, Kind: slithub_ssoenforce_model.KindToken, CredentialID: 991, CreatedBy: member.ID})
	require.NoError(t, err)
	assert.Nil(t, Refuse(ctx, Request{Doer: member, OwnerID: org3, Data: tok}), "an authorized token passes")

	grant := map[string]any{middleware.ContextDataKeyAuthCredential: "oauth2-grant:1"}
	require.NoError(t, slithub_ssoenforce_model.DeleteSession(ctx, member.ID, src))
	assert.NotNil(t, Refuse(ctx, Request{Doer: member, OwnerID: org3, Data: grant}), "an OAuth2 grant needs a session")
	require.NoError(t, slithub_ssoenforce_model.UpsertSession(ctx, member.ID, src, int64(timeutil.TimeStampNow())+60))
	assert.Nil(t, Refuse(ctx, Request{Doer: member, OwnerID: org3, Data: grant}), "a session after enforcement passes")

	assert.Nil(t, Refuse(ctx, Request{Doer: member, OwnerID: org3, Data: map[string]any{"LoginMethod": actionTokenMethod}}), "an Actions token is exempt")
	assert.Nil(t, Refuse(ctx, Request{Doer: member, OwnerID: org3, Session: session.NewMockMemStore("b"), Path: setting.AppSubURL + "/org/org3/settings/sso"}), "the settings path is exempt")

	// a group row protects a descendant: subgroup 7 under org 3 (in-memory tree)
	grouptree.Replace([]grouptree.Node{{OrgID: 7, ParentID: org3, Segment: "sub", Depth: 2}}, map[int64]string{org3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	r = Refuse(ctx, Request{Doer: member, OwnerID: 7, Session: session.NewMockMemStore("c")})
	require.NotNil(t, r)
	assert.Equal(t, setting.AppSubURL+"/org/org3/saml", r.Link, "the link names the root organisation")
}

type privCtx struct {
	context.Context
	status int
}

func (p *privCtx) PrivateUserErrorf(status int, _ string, _ ...any) { p.status = status }

func TestRefuseServ(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	member := pick(t, ctx, org3, true)
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, org3, 1))
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(func() {
		_ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), org3)
		slithub_ssoenforce_model.ResetCache()
	})

	p := &privCtx{Context: ctx}
	assert.False(t, RefuseServ(p, &asymkey_model.PublicKey{ID: 50, Type: asymkey_model.KeyTypeDeploy}, member, "org3", ""), "a deploy key is exempt")
	key := &asymkey_model.PublicKey{ID: 51, OwnerID: member.ID, Type: asymkey_model.KeyTypeUser}
	assert.True(t, RefuseServ(p, key, member, "org3", ""))
	assert.Equal(t, http.StatusForbidden, p.status)
	_, err := slithub_ssoenforce_model.InsertAuthorization(ctx, &slithub_ssoenforce_model.Authorization{OwnerID: org3, UserID: member.ID, Kind: slithub_ssoenforce_model.KindSSHKey, CredentialID: 51, CreatedBy: member.ID})
	require.NoError(t, err)
	assert.False(t, RefuseServ(&privCtx{Context: ctx}, key, member, "org3", ""), "an authorized user key passes")
}

func TestBeginSSO(t *testing.T) {
	defer test.MockVariableValue(&setting.SessionConfig.Maxlifetime, int64(3600))()
	now := time.Unix(1_000_000, 0)
	assert.Equal(t, now.Unix()+3600, SSOUntil(now, time.Time{}), "absent: the session lifetime")
	assert.Equal(t, now.Unix()+20, SSOUntil(now, now.Add(20*time.Second)), "an earlier IdP end wins")
	assert.Equal(t, now.Unix()+3600, SSOUntil(now, now.Add(2*time.Hour)), "a later IdP end does not extend")
}

func TestExemptPathExact(t *testing.T) {
	for _, p := range []string{"/org/o/settings/sso", "/org/o/settings/sso/", "/api/v1/orgs/o/sso_enforcement", "/api/v1/orgs/o/sso_authorizations/token/3"} {
		assert.True(t, exemptPath(setting.AppSubURL+p), p)
	}
	for _, p := range []string{"/org/o/settings/ssoX", "/org/o/settings/sso/x", "/org/o/settings/sso_x", "/api/v1/orgs/o/repos", "/o/settings/sso"} {
		assert.False(t, exemptPath(setting.AppSubURL+p), p)
	}
}
