// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test // slithub: BR-IAM-04-001

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	asymkey_model "gitea.dev/models/asymkey"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"
	apiv1 "gitea.dev/routers/api/v1"
	"gitea.dev/services/auth/source/ldap"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestX25PublicOnlyTokenPrivateOrg: contract X25 item 7: a public-only token answers a stranger on a private
// organisation like a missing name; a member keeps the refusal.
func TestX25PublicOnlyTokenPrivateOrg(t *testing.T) {
	prepareAuditDB(t)
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	org := newOrg(t, owner, "x25-private", structs.VisibleTypePrivate)
	require.NoError(t, organization.AddOrgUser(t.Context(), org.ID, 4))
	team, err := organization.GetOwnerTeam(t.Context(), org.ID)
	require.NoError(t, err)
	r := apiv1.Routes()
	const scope = auth_model.AccessTokenScope("public-only,read:organization,read:user")
	stranger, member := newToken(t, 5, scope), newToken(t, 4, scope)

	for path, names := range map[string][2]string{
		"/orgs/{name}":       {org.Name, "x25-missing"},
		"/users/{name}/orgs": {org.Name, "x25-missing"},
		"/teams/{name}":      {strconv.FormatInt(team.ID, 10), "999999"},
	} {
		refused := x24Answer(t, r, stranger, "GET", path, names[0], "")
		assert.True(t, strings.HasPrefix(refused, "404 "), "%s: %s", path, refused)
		assert.Equal(t, x24Answer(t, r, stranger, "GET", path, names[1], ""), refused, path)
		assert.Equal(t, http.StatusForbidden, call(t, r, member, "GET", strings.ReplaceAll(path, "{name}", names[0]), "").Code, "member %s", path)
	}
	// the answer of a missing name holds it in lower case, however it was asked
	typed := func(name string) string {
		body := call(t, r, stranger, "GET", "/users/"+strings.ToUpper(name)+"/orgs", "").Body.String()
		return strings.ReplaceAll(body, name, "{name}")
	}
	assert.Equal(t, typed("x25-missing"), typed(org.Name))
}

// TestX25ForeignKey: contract X25 item 8: the key of another person answers like a missing one on delete and is not
// found by fingerprint, except for an administrator.
func TestX25ForeignKey(t *testing.T) {
	prepareAuditDB(t)
	source := &auth_model.Source{Type: auth_model.LDAP, Name: "x25-ldap", IsActive: true, Cfg: &ldap.Source{AttributeSSHPublicKey: "sshPublicKey"}}
	require.NoError(t, auth_model.CreateSource(t.Context(), source))
	key := func(name string, ownerID, sourceID int64) *asymkey_model.PublicKey {
		k := &asymkey_model.PublicKey{OwnerID: ownerID, Name: name, Fingerprint: "SHA256:" + name, Content: "ssh-ed25519 AAAA" + name,
			Mode: perm.AccessModeWrite, Type: asymkey_model.KeyTypeUser, LoginSourceID: sourceID}
		require.NoError(t, db.Insert(t.Context(), k))
		return k
	}
	foreign, managed, own := key("x25-foreign", 2, 0), key("x25-managed", 2, source.ID), key("x25-own", 5, 0)
	r := apiv1.Routes()
	stranger := newToken(t, 5, auth_model.AccessTokenScopeAll)
	admin := newToken(t, 1, auth_model.AccessTokenScopeAll)
	del := "/user/keys/{name}"
	missing := x24Answer(t, r, stranger, "DELETE", del, "999999", "")
	assert.True(t, strings.HasPrefix(missing, "404 "), missing)
	for _, k := range []*asymkey_model.PublicKey{foreign, managed} {
		assert.Equal(t, missing, x24Answer(t, r, stranger, "DELETE", del, strconv.FormatInt(k.ID, 10), ""), k.Name)
		unittest.AssertExistsAndLoadBean(t, &asymkey_model.PublicKey{ID: k.ID})
	}

	search := func(token, fingerprint string) string {
		resp := call(t, r, token, "GET", "/user/keys?fingerprint="+fingerprint, "")
		require.Equal(t, http.StatusOK, resp.Code)
		return strings.TrimSpace(resp.Body.String())
	}
	assert.Equal(t, "[]", search(stranger, foreign.Fingerprint))
	assert.Contains(t, search(stranger, own.Fingerprint), own.Name)
	assert.Contains(t, search(admin, foreign.Fingerprint), foreign.Name)

	assert.Equal(t, http.StatusNoContent, call(t, r, stranger, "DELETE", "/user/keys/"+strconv.FormatInt(own.ID, 10), "").Code)
	assert.Equal(t, http.StatusNoContent, call(t, r, admin, "DELETE", "/user/keys/"+strconv.FormatInt(foreign.ID, 10), "").Code)
}
