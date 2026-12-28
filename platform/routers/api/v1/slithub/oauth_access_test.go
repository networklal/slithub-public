// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	apiv1 "gitea.dev/routers/api/v1"
	"gitea.dev/routers/api/v1/slithub"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOAuthAccessRoutes (contract S42 6(b), BR-IAM-05-015): non-owner 404, restricted token refused, token as the
// Basic password refused, list paging headers.
func TestOAuthAccessRoutes(t *testing.T) {
	prepareAuditDB(t)
	r := apiv1.Routes()
	for _, appID := range []int64{1, 2} {
		_, err := db.GetEngine(t.Context()).Exec("INSERT INTO oauth2_grant (user_id, application_id, counter, scope, created_unix, updated_unix) VALUES (2, ?, 1, '', 1, 1)", appID)
		require.NoError(t, err)
	}
	owner := newToken(t, 2, auth_model.AccessTokenScopeAll)
	member := newToken(t, 4, auth_model.AccessTokenScopeAll)
	assert.Equal(t, http.StatusNotFound, call(t, r, member, http.MethodGet, "/orgs/org3/oauth_access", "").Code, "a member is not an owner")
	assert.Equal(t, http.StatusNotFound, call(t, r, member, http.MethodPost, "/orgs/org3/oauth_access/2/approve", "").Code)
	restricted := restrictedToken(t, "s42-r", 2, 3)
	assert.NotEqual(t, http.StatusOK, call(t, r, restricted.Token, http.MethodPost, "/orgs/org3/oauth_access/2/approve", "").Code, "a restricted token is refused")
	assert.Equal(t, http.StatusUnauthorized, callBasic(t, r, "user2", owner, http.MethodPost, "/orgs/org3/oauth_access/2/approve", "").Code, "a token as the Basic password")

	resp := call(t, r, owner, http.MethodGet, "/orgs/org3/oauth_access?limit=1", "")
	assert.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, "2", resp.Header().Get("X-Total-Count"))
	assert.Contains(t, resp.Header().Get("Link"), "rel=\"next\"")
	resp = call(t, r, owner, http.MethodPost, "/orgs/org3/oauth_access/2/approve", "")
	assert.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), `"state":"approved"`)
	assert.Equal(t, http.StatusUnprocessableEntity, call(t, r, owner, http.MethodPost, "/orgs/org3/oauth_access/2/maybe", "").Code)
}

func TestOAuthAccessOwnOnlyByRequesterID(t *testing.T) {
	prepareAuditDB(t)
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	other := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 28})
	const appID int64 = 2
	for _, uid := range []int64{member.ID, other.ID} {
		require.NoError(t, db.Insert(t.Context(), &auth_model.OAuth2Grant{UserID: uid, ApplicationID: appID, Counter: 1}))
	}

	request := func(doer *user_model.User, reason string) *api.SlithubOAuthAccessRequest {
		t.Helper()
		ctx, resp := contexttest.MockAPIContext(t, "POST /api/v1/orgs/org3/oauth_access/requests")
		ctx.Doer = doer
		ctx.Org = &context.APIOrganization{Organization: org}
		web.SetForm(ctx, &api.SlithubOAuthAccessRequestOption{AppID: appID, Reason: reason})
		slithub.OrgRequestOAuthAccess(ctx)
		require.Equal(t, http.StatusCreated, resp.Code)
		var entry api.SlithubOAuthAccessEntry
		require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &entry))
		require.Len(t, entry.Requests, 1)
		return entry.Requests[0]
	}
	first := request(other, "other synthetic request")
	assert.Equal(t, other.Name, first.Requester)
	assert.Equal(t, "other synthetic request", first.Reason)
	own := request(member, "own synthetic request")
	assert.Equal(t, member.Name, own.Requester)
	assert.Equal(t, "own synthetic request", own.Reason)

	// A case-only rename keeps the test in the database. The request retains the old name snapshot.
	renamed := *member
	require.NoError(t, user_service.RenameUser(t.Context(), &renamed, "USER4", &renamed))
	require.NotEqual(t, member.Name, renamed.Name)
	own = request(member, "own synthetic request")
	assert.Equal(t, renamed.Name, own.Requester)
	assert.Equal(t, "own synthetic request", own.Reason)
}
