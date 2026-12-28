// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/structs"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAuditViewRoutes (contract S16 6(b)): token scope and object refusal of the audit list routes and the catalogue.
func TestAuditViewRoutes(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	org := newOrg(t, owner, "s16-routes", structs.VisibleTypePublic)
	r := apiv1.Routes()

	cases := []struct {
		name  string
		uid   int64
		scope auth_model.AccessTokenScope
		path  string
		want  int
	}{
		{"instance without read:admin", 1, auth_model.AccessTokenScopeReadRepository, "/admin/audit/events", http.StatusForbidden},
		{"instance non-admin", 5, auth_model.AccessTokenScopeReadAdmin, "/admin/audit/events", http.StatusForbidden},
		{"group without read:organization", 5, auth_model.AccessTokenScopeReadUser, "/orgs/" + org.Name + "/audit/events", http.StatusForbidden},
		{"group non-member", 5, auth_model.AccessTokenScopeReadOrganization, "/orgs/" + org.Name + "/audit/events", http.StatusNotFound},
		{"group public-only token", 5, auth_model.AccessTokenScope("public-only,read:organization"), "/orgs/" + org.Name + "/audit/events", http.StatusForbidden},
		{"project without read:repository", 5, auth_model.AccessTokenScopeReadUser, "/repos/user2/repo2/audit/events", http.StatusForbidden},
		{"project without access", 5, auth_model.AccessTokenScopeReadRepository, "/repos/user2/repo2/audit/events", http.StatusNotFound},
		{"types without read:repository", 5, auth_model.AccessTokenScopeReadUser, "/audit/types", http.StatusForbidden},
		{"group owner", 2, auth_model.AccessTokenScopeReadOrganization, "/orgs/" + org.Name + "/audit/events", http.StatusOK},
	}
	for _, c := range cases {
		resp := call(t, r, newToken(t, c.uid, c.scope), http.MethodGet, c.path, "")
		assert.Equal(t, c.want, resp.Code, c.name)
	}
}

// TestAuditListUnknownAction (contract X9 4.6): an action that is neither a type nor a family is refused with 422
// instead of being dropped; an exact type and a family of the view answer 200.
func TestAuditListUnknownAction(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	org := newOrg(t, owner, "x9-action", structs.VisibleTypePublic)
	tok := newToken(t, owner.ID, auth_model.AccessTokenScopeReadOrganization)
	r := apiv1.Routes()
	base := "/orgs/" + org.Name + "/audit/events?action="

	resp := call(t, r, tok, http.MethodGet, base+"no:such:action", "")
	require.Equal(t, http.StatusUnprocessableEntity, resp.Code)
	var body struct {
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
	assert.True(t, strings.HasPrefix(body.Message, "rule action"), body.Message)

	for _, action := range []string{"repository:create", "organization:member"} {
		resp = call(t, r, tok, http.MethodGet, base+action, "")
		assert.Equal(t, http.StatusOK, resp.Code, action)
	}
}
