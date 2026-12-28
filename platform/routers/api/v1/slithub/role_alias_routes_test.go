// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/json"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRoleKeyAliasesEverySurface: contract X13b 4.14 (X13-41, A-145 item 4): a role key accepted by one API surface
// is accepted by the others, parsed by ParseRoleKey (trimmed, any case).
func TestRoleKeyAliasesEverySurface(t *testing.T) {
	prepareAppRoutes(t)
	ctx := t.Context()
	r := apiv1.Routes()
	tok := newToken(t, 2, auth_model.AccessTokenScopeAll)
	collab := "/repos/user2/repo1/collaborators/user4"
	mode := func() perm.AccessMode {
		c := unittest.AssertExistsAndLoadBean(t, &repo_model.Collaboration{RepoID: 1, UserID: 4})
		return c.Mode
	}

	resp := call(t, r, tok, http.MethodPut, collab, `{"permission":" Reporter "}`)
	require.Equal(t, http.StatusNoContent, resp.Code, resp.Body.String())
	assert.Equal(t, perm.AccessModeRead, mode())
	resp = call(t, r, tok, http.MethodPut, collab, `{"permission":"DEVELOPER"}`)
	require.Equal(t, http.StatusNoContent, resp.Code, resp.Body.String())
	assert.Equal(t, perm.AccessModeWrite, mode())
	resp = call(t, r, tok, http.MethodPut, collab, `{"permission":"Triage"}`)
	require.Equal(t, http.StatusNoContent, resp.Code, resp.Body.String())
	a, err := slithub_role_model.GetAssignment(ctx, slithub_role_model.ScopeRepo, 1, slithub_role_model.PrincipalUser, 4)
	require.NoError(t, err)
	require.NotNil(t, a)
	assert.Equal(t, slithub_role_model.KeyTriage, a.RoleKey)

	resp = call(t, r, tok, http.MethodPut, "/orgs/org3/roles/%20Developer%20/users/user4", "")
	assert.Equal(t, http.StatusNoContent, resp.Code, resp.Body.String())

	resp = call(t, r, tok, http.MethodPost, "/repos/user2/repo1/invitations", `{"username":"user10","role":" Owner "}`)
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	var inv struct {
		Role string `json:"role"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &inv))
	assert.Equal(t, slithub_role_model.KeyOwner, inv.Role)

	for _, bad := range []string{"boss", "none"} {
		resp = call(t, r, tok, http.MethodPut, "/repos/user2/repo1/collaborators/user5", `{"permission":"`+bad+`"}`)
		assert.Equal(t, http.StatusUnprocessableEntity, resp.Code, bad)
		assert.Contains(t, resp.Body.String(), "permission: rule enum: one of read, write, admin, reporter, developer, owner", bad)
	}
	unittest.AssertNotExistsBean(t, &repo_model.Collaboration{RepoID: 1, UserID: 5})
}
