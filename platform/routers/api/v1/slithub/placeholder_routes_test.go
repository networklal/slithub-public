// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test // slithub: BR-MIG-04-008

import (
	"net/http"
	"strconv"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/organization"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"
	apiv1 "gitea.dev/routers/api/v1"
	slithub_placeholder "gitea.dev/services/slithub/placeholder"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPlaceholderBulkReassignScope (A-19): the owner's token without the write scope gets 403.
func TestPlaceholderBulkReassignScope(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.com")() // the unit test settings leave it empty
	ctx := t.Context()
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	mapper, err := slithub_placeholder.NewMapper(ctx, org.AsUser(), "source.example.com", "gitea", nil)
	require.NoError(t, err)
	_, err = mapper.UserID(ctx, 1, "one")
	require.NoError(t, err)
	row := unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Placeholder{TopOrgID: org.ID, SourceUserID: 1})
	r := web.NewRouter()
	r.Mount("/api/v1", apiv1.Routes())
	body := `{"reassignments":[{"placeholder":"` + strconv.FormatInt(row.ID, 10) + `","target":"user5"}]}`
	post := func(scope auth_model.AccessTokenScope) (int, string) {
		resp := call(t, r, newToken(t, 2, scope), "POST", "/api/v1/orgs/org3/placeholders/reassign", body)
		return resp.Code, resp.Body.String()
	}

	code, text := post(auth_model.AccessTokenScopeReadOrganization)
	assert.Equal(t, http.StatusForbidden, code, text)
	assert.Contains(t, text, "token does not have at least one of required scope")
	unittest.AssertNotExistsBean(t, &slithub_placeholder_model.Reassignment{PlaceholderID: row.ID})

	code, text = post(auth_model.AccessTokenScopeWriteOrganization)
	assert.Equal(t, http.StatusOK, code, text)
	assert.Contains(t, text, `"processed":1`)
	unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Reassignment{PlaceholderID: row.ID})
}
