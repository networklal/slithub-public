// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"strconv"
	"testing"

	slithub_signin_model "gitea.dev/models/slithub/signin"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSessionRoutes(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	row := &slithub_signin_model.Session{UserID: 2}
	require.NoError(t, slithub_signin_model.InsertSession(t.Context(), row))

	ctx, resp := contexttest.MockAPIContext(t, "DELETE /api/v1/user/sessions/1")
	ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	ctx.SetPathParam("id", strconv.FormatInt(row.ID, 10))
	RevokeMySession(ctx)
	assert.Equal(t, http.StatusNotFound, resp.Code, "a session of another user is not found")

	ctx, resp = contexttest.MockAPIContext(t, "DELETE /api/v1/admin/users/user2/sessions")
	ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	ctx.ContextUser = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	RevokeUserSessions(ctx)
	assert.Equal(t, http.StatusForbidden, resp.Code, "a non-administrator is refused")
}
