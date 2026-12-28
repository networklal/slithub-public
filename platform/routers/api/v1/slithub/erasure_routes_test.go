// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"strconv"
	"testing"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	erasure_model "gitea.dev/models/slithub/erasure"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	apiv1 "gitea.dev/routers/api/v1"
	slithub_erasure "gitea.dev/services/slithub/erasure"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestErasureRoutes (contract S5 6(b), X8b 4.17 part K): no write:admin 403 on POST; POST 202 pending and no deletion
// until RunDue; 404 for an unknown ID; 409 on the cancel of a done request.
func TestErasureRoutes(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor),
		new(slithub_audit_model.Redaction), new(erasure_model.Request), new(erasure_model.ErasedEmail)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	t.Cleanup(func() { registry.Replace(nil) })

	subject := &user_model.User{Name: "erasure-route1", Email: "erasure-route1@example.com", IsActive: true}
	require.NoError(t, user_model.CreateUser(t.Context(), subject, &user_model.Meta{}))
	require.NoError(t, db.Insert(t.Context(), &auth_model.TwoFactor{UID: 1})) // the F6 administrator guard passes
	readTok := newToken(t, 1, auth_model.AccessTokenScopeReadAdmin)
	writeTok := newToken(t, 1, auth_model.AccessTokenScopeWriteAdmin)
	r := apiv1.Routes()
	body := `{"kind":"delete","user_id":` + strconv.FormatInt(subject.ID, 10) + `}`

	assert.Equal(t, http.StatusForbidden, call(t, r, readTok, "POST", "/admin/erasures", body).Code)
	n, err := db.GetEngine(t.Context()).Count(new(erasure_model.Request))
	require.NoError(t, err)
	assert.Zero(t, n)

	resp := call(t, r, writeTok, "POST", "/admin/erasures", body)
	require.Equal(t, http.StatusAccepted, resp.Code, resp.Body.String())
	var got struct {
		ID    int64  `json:"id"`
		State string `json:"state"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &got))
	assert.Equal(t, "pending", got.State)
	unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: subject.ID})

	assert.Equal(t, http.StatusNotFound, call(t, r, readTok, "GET", "/admin/erasures/424242", "").Code)

	require.NoError(t, slithub_erasure.RunDue(t.Context(), user_model.NewGhostUser()))
	unittest.AssertNotExistsBean(t, &user_model.User{ID: subject.ID})
	done, err := erasure_model.GetByID(t.Context(), got.ID)
	require.NoError(t, err)
	require.Equal(t, erasure_model.StateDone, done.State, done.Failure)
	assert.Equal(t, http.StatusConflict, call(t, r, writeTok, "POST", "/admin/erasures/"+strconv.FormatInt(got.ID, 10)+"/cancel", "").Code)
}
