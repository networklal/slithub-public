// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"context"
	"net/http"
	"net/http/httptest"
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
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// S11 GET /orgs/{org}/deletion hides deleted_by from a member and an anonymous viewer (X8-33, A-100).
func TestGroupDeletionHidesDeletedBy(t *testing.T) {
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
	org := newOrg(t, owner, "x8-hide", structs.VisibleTypePublic)
	require.NoError(t, organization.AddOrgUser(t.Context(), org.ID, 4))
	r := apiv1.Routes()
	resp := call(t, r, newToken(t, owner.ID, auth_model.AccessTokenScopeWriteOrganization), "DELETE", "/orgs/"+org.Name, "")
	require.Equal(t, http.StatusNoContent, resp.Code, resp.Body.String())

	for _, c := range []struct {
		uid  int64
		want bool
	}{{owner.ID, true}, {1, true}, {4, false}} {
		resp = call(t, r, newToken(t, c.uid, auth_model.AccessTokenScopeReadOrganization), "GET", "/orgs/"+org.Name+"/deletion", "")
		require.Equal(t, http.StatusOK, resp.Code, "user %d: %s", c.uid, resp.Body.String())
		var d map[string]any
		require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &d))
		_, has := d["deleted_by"]
		assert.Equal(t, c.want, has, "user %d", c.uid)
		assert.NotEmpty(t, d["full_path"])
	}

	req := httptest.NewRequest(http.MethodGet, "/orgs/"+org.Name+"/deletion", nil)
	reqCtx, reqDone := context.WithCancel(reqctx.NewRequestContextForTest(t)) // the request ends with ServeHTTP, not with the test
	defer reqDone()
	req = req.WithContext(reqCtx)
	anon := httptest.NewRecorder()
	r.ServeHTTP(anon, req)
	reqDone()
	assert.Equal(t, http.StatusNotFound, anon.Code)
}
