// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_group_model "gitea.dev/models/slithub/group"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newToken(t *testing.T, uid int64, scope auth_model.AccessTokenScope) string {
	tok := &auth_model.AccessToken{UID: uid, Name: "s11-" + string(scope), Scope: scope}
	require.NoError(t, auth_model.NewAccessToken(t.Context(), tok))
	return tok.Token
}

func call(t *testing.T, r *web.Router, token, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	reqCtx, reqDone := context.WithCancel(reqctx.NewRequestContextForTest(t)) // the request ends with ServeHTTP, not with the test
	defer reqDone()
	req = req.WithContext(reqCtx)
	req.Header.Set("Authorization", "token "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp := httptest.NewRecorder()
	r.ServeHTTP(resp, req)
	return resp
}

func newOrg(t *testing.T, owner *user_model.User, name string, vis structs.VisibleType) *organization.Organization {
	org := &organization.Organization{Name: name, Visibility: vis, Type: user_model.UserTypeOrganization, IsActive: true}
	require.NoError(t, organization.CreateOrganization(t.Context(), org, owner))
	return org
}

// TestGroupDeletionRoutes (contract S11 6(b)): token scope, route refusal and visibility of the
// group deletion REST routes, through the real router.
func TestGroupDeletionRoutes(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	require.NoError(t, slithub_group_model.Load(t.Context()))
	t.Cleanup(func() { registry.Replace(nil); grouptree.SetPending(nil) })

	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	org := newOrg(t, owner, "s11-routes", structs.VisibleTypePublic)
	readTok := newToken(t, owner.ID, auth_model.AccessTokenScopeReadOrganization)
	writeTok := newToken(t, owner.ID, auth_model.AccessTokenScopeWriteOrganization)
	allTok := newToken(t, owner.ID, auth_model.AccessTokenScopeAll)
	r := apiv1.Routes()

	// a read:organization token is refused on restore and purge, before and after the delete; nothing changes
	for _, p := range []string{"/restore", "/purge"} {
		resp := call(t, r, readTok, "POST", "/orgs/"+org.Name+"/deletion"+p, `{"confirm_path":"s11-routes"}`)
		assert.Equal(t, http.StatusForbidden, resp.Code, p)
	}
	assert.False(t, grouptree.IsPendingDeletion(org.ID))

	resp := call(t, r, writeTok, "DELETE", "/orgs/"+org.Name, "")
	require.Equal(t, http.StatusNoContent, resp.Code, resp.Body.String())
	require.True(t, grouptree.IsPendingDeletion(org.ID))

	resp = call(t, r, writeTok, "POST", "/orgs/"+org.Name+"/repos", `{"name":"r1"}`)
	assert.Equal(t, http.StatusConflict, resp.Code, resp.Body.String())
	resp = call(t, r, writeTok, "PATCH", "/orgs/"+org.Name, `{"description":"x"}`)
	assert.Equal(t, http.StatusConflict, resp.Code, resp.Body.String())

	resp = call(t, r, readTok, "GET", "/orgs/"+org.Name+"/deletion", "")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var d map[string]any
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &d))
	assert.NotEmpty(t, d["due_at"])

	for _, p := range []string{"/restore", "/purge"} {
		resp = call(t, r, readTok, "POST", "/orgs/"+org.Name+"/deletion"+p, `{"confirm_path":"s11-routes"}`)
		assert.Equal(t, http.StatusForbidden, resp.Code, p)
	}
	assert.True(t, grouptree.IsPendingDeletion(org.ID))
	unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: org.ID})

	resp = call(t, r, writeTok, "POST", "/orgs/"+org.Name+"/deletion/purge", `{"confirm_path":"s11-routes-wrong"}`)
	assert.Equal(t, http.StatusUnprocessableEntity, resp.Code, resp.Body.String())
	unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: org.ID})

	// a non-administrator token, even with every scope, is refused on the administrator list
	resp = call(t, r, allTok, "GET", "/admin/group_deletions", "")
	assert.Equal(t, http.StatusForbidden, resp.Code)

	// a private pending organisation stays hidden from a non-member: no 409 that names it (R6)
	priv := newOrg(t, owner, "s11-routes-private", structs.VisibleTypePrivate)
	resp = call(t, r, writeTok, "DELETE", "/orgs/"+priv.Name, "")
	require.Equal(t, http.StatusNoContent, resp.Code, resp.Body.String())
	team, err := organization.GetOwnerTeam(t.Context(), priv.ID)
	require.NoError(t, err)
	strangerTok := newToken(t, 4, auth_model.AccessTokenScopeWriteOrganization)
	for _, c := range [][2]string{{"PATCH", "/orgs/" + priv.Name}, {"PUT", "/teams/" + strconv.FormatInt(team.ID, 10) + "/members/user4"}} {
		resp = call(t, r, strangerTok, c[0], c[1], `{"description":"x"}`)
		assert.NotEqual(t, http.StatusConflict, resp.Code, c[1])
		assert.NotContains(t, resp.Body.String(), priv.Name, c[1])
	}
}
