// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"testing"
	"time"

	"gitea.dev/modules/session"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRequireRecentAuthGetDoesNotExtend(t *testing.T) {
	sess := session.NewMockMemStore("reauth")
	recent := time.Now().Add(-time.Minute).Unix()
	require.NoError(t, sess.Set(session.KeySlithubReauthUnix, recent))

	ctx, resp := contexttest.MockContext(t, "GET /user/settings/security/two_factor/enroll", contexttest.MockContextOption{SessionStore: sess})
	RequireRecentAuth(ctx)
	assert.False(t, ctx.Written())
	assert.Equal(t, recent, sess.Get(session.KeySlithubReauthUnix), "a recent GET does not extend the window")
	assert.Equal(t, http.StatusOK, resp.Code)

	ctx, _ = contexttest.MockContext(t, "POST /user/settings/security/two_factor/enroll", contexttest.MockContextOption{SessionStore: sess})
	RequireRecentAuth(ctx)
	assert.False(t, ctx.Written())
	assert.Greater(t, sess.Get(session.KeySlithubReauthUnix).(int64), recent, "a recent POST writes now")

	require.NoError(t, sess.Set(session.KeySlithubReauthUnix, time.Now().Add(-48*time.Hour).Unix()))
	ctx, resp = contexttest.MockContext(t, "GET /user/settings/security/two_factor/enroll", contexttest.MockContextOption{SessionStore: sess})
	RequireRecentAuth(ctx)
	assert.Equal(t, http.StatusSeeOther, resp.Code)
	assert.Contains(t, resp.Header().Get("Location"), "/user/reauth?redirect_to=")
}
