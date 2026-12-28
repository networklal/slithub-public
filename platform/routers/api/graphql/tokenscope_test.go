// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package graphql

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

// TestGraphQLRefusesRestrictedToken (X11-37): a token with a restriction row cannot use GraphQL; an unrestricted token
// gets its answer. The request runs the tail of authenticate (the token check, then Serve) after the token sign-in.
func TestGraphQLRefusesRestrictedToken(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	u2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	post := func(tokenID int64) (int, string) {
		c, resp := contexttest.MockAPIContext(t, "POST /api/graphql")
		c.Req.Body = io.NopCloser(strings.NewReader(`{"query":"{ __typename }"}`))
		c.Data[middleware.ContextDataKeyAuthCredential] = "access-token:" + strconv.FormatInt(tokenID, 10)
		if !refuseRestrictedToken(c, u2) {
			c.Doer, c.IsSigned = u2, true
			Serve(c)
		}
		return resp.Code, resp.Body.String()
	}
	restricted := &auth_model.AccessToken{UID: 2, Name: "x11b-gql-r", Scope: "read:repository"}
	require.NoError(t, auth_model.NewAccessToken(ctx, restricted))
	require.NoError(t, tokenscope.SaveRestriction(ctx, &tokenscope.Restriction{TokenID: restricted.ID, OwnerID: 2}))
	free := &auth_model.AccessToken{UID: 2, Name: "x11b-gql-f", Scope: "read:repository"}
	require.NoError(t, auth_model.NewAccessToken(ctx, free))

	code, body := post(restricted.ID)
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, body, "token: rule restriction: a restricted access token cannot use GraphQL")
	code, _ = post(free.ID)
	assert.Equal(t, http.StatusOK, code)
}
