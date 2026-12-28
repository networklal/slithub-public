// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/unittest"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRoleNameMessages (X12-36, BR-IAM-04-013 #1): the service answers a missing or long role name with its rule.
func TestRoleNameMessages(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	tok := newToken(t, 2, auth_model.AccessTokenScopeWriteOrganization)
	r := apiv1.Routes()

	resp := call(t, r, tok, http.MethodPost, "/orgs/org3/roles", `{"base_role":"developer"}`)
	assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
	assert.Contains(t, resp.Body.String(), "name: rule required")

	resp = call(t, r, tok, http.MethodPost, "/orgs/org3/roles", `{"name":"`+strings.Repeat("n", 51)+`","base_role":"developer"}`)
	assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
	assert.Contains(t, resp.Body.String(), "name: rule max_size")

	resp = call(t, r, tok, http.MethodPost, "/orgs/org3/roles", `{"name":"x12b-valid","base_role":"developer"}`)
	assert.Equal(t, http.StatusCreated, resp.Code)
}
