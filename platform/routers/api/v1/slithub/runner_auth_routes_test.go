// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	actions_model "gitea.dev/models/actions"
	auth_model "gitea.dev/models/auth"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/json"
	"gitea.dev/modules/slithub/registry"
	apiv1 "gitea.dev/routers/api/v1"
	slithub_runner "gitea.dev/services/slithub/runner"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRunnerTokenRoutesGuards (contract S39 6 (b), BR-IAM-05-016): through the real router, a restricted token 403, a public-only owner token 403 (A-85),
// Basic with a token as password 401, an auditor 403, a foreign runner 404, the organisation owner 201 and 200;
// with actions.runner_auth_tokens on the shared registration token is refused 403 with the rule text.
func TestRunnerTokenRoutesGuards(t *testing.T) {
	prepareAppRoutes(t)
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsRunnerRegistrationEnabled, Value: true}})
	r := apiv1.Routes()
	owner := newToken(t, 2, auth_model.AccessTokenScopeAll) // user2 owns org3
	const create = "/orgs/org3/actions/runners"
	body := `{"name":"s39-r"}`

	resp := call(t, r, owner, http.MethodPost, create, body)
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	var got struct {
		ID      int64  `json:"id"`
		UUID    string `json:"uuid"`
		Token   string `json:"token"`
		OwnerID int64  `json:"owner_id"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &got))
	assert.True(t, strings.HasPrefix(got.Token, "slrt_"))
	assert.EqualValues(t, 3, got.OwnerID)
	tokenPath := create + "/" + strconv.FormatInt(got.ID, 10) + "/token"

	rotated := call(t, r, owner, http.MethodPost, tokenPath, "")
	require.Equal(t, http.StatusOK, rotated.Code, rotated.Body.String())
	assert.NotContains(t, rotated.Body.String(), got.Token)

	restricted := restrictedToken(t, "s39-restricted", 3)
	assert.Equal(t, http.StatusForbidden, call(t, r, restricted.Token, http.MethodPost, create, body).Code, "restricted create")
	assert.Equal(t, http.StatusForbidden, call(t, r, restricted.Token, http.MethodPost, tokenPath, "").Code, "restricted rotate")
	assert.Equal(t, http.StatusUnauthorized, callBasic(t, r, "user2", owner, http.MethodPost, create, body).Code, "token as password")
	// A-85: a public-only owner token is refused on the write routes even for a public organisation (org3 is public)
	publicOnly := newToken(t, 2, auth_model.AccessTokenScopePublicOnly+","+auth_model.AccessTokenScopeAll)
	assert.Equal(t, http.StatusForbidden, call(t, r, publicOnly, http.MethodPost, create, body).Code, "public-only create")
	assert.Equal(t, http.StatusForbidden, call(t, r, publicOnly, http.MethodPost, tokenPath, "").Code, "public-only rotate")
	assert.Equal(t, http.StatusForbidden, call(t, r, publicOnly, http.MethodDelete, tokenPath, "").Code, "public-only revoke")
	assert.Equal(t, http.StatusUnauthorized, callBasic(t, r, "user2", owner, http.MethodDelete, tokenPath, "").Code, "token as password revoke")

	// a runner of another owner is not found through the organisation route
	foreign := &actions_model.ActionRunner{UUID: "s39-foreign", Name: "foreign", OwnerID: 1}
	foreign.GenerateAndFillToken()
	require.NoError(t, actions_model.CreateRunner(t.Context(), foreign))
	assert.Equal(t, http.StatusNotFound, call(t, r, owner, http.MethodPost, create+"/"+strconv.FormatInt(foreign.ID, 10)+"/token", "").Code)
	assert.Equal(t, http.StatusNotFound, call(t, r, owner, http.MethodDelete, create+"/"+strconv.FormatInt(foreign.ID, 10)+"/token", "").Code)

	assert.Equal(t, http.StatusNoContent, call(t, r, owner, http.MethodDelete, tokenPath, "").Code, "owner revoke")

	require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 2, true))
	assert.Equal(t, http.StatusForbidden, call(t, r, owner, http.MethodPost, create, body).Code, "auditor create")
	require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 2, false))
	unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRunner{ID: got.ID}) // revoked runner stays

	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsRunnerRegistrationEnabled, Value: true},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsRunnerAuthTokens, Value: true},
	})
	shared := call(t, r, owner, http.MethodPost, create+"/registration-token", "")
	assert.Equal(t, http.StatusForbidden, shared.Code)
	assert.Contains(t, shared.Body.String(), slithub_runner.MsgSharedTokensOff)
	// the /admin form routes through the same shared.GetRegistrationToken; its group adds the administrator
	// two-factor guard, which the Go test database does not satisfy, so the organisation form stands for all four.
}
