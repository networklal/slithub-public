// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"net/http"
	"testing"

	"gitea.dev/modules/slithub/limit"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCountCreate(t *testing.T) {
	fixed(t, map[string]any{
		registry.KeyRatelimitIssueCreateLimit: int64(1), registry.KeyRatelimitIssueCreateWindow: int64(60),
		registry.KeyRatelimitContentCreateLimit: int64(5), registry.KeyRatelimitContentCreateWindow: int64(60),
	})
	ctx := t.Context()
	require.NoError(t, limit.CountIssue(ctx, 7))
	err := limit.CountIssue(ctx, 7)
	r, ok := limit.AsRefusal(err)
	require.True(t, ok)
	assert.Equal(t, http.StatusTooManyRequests, r.RefusalStatus())
	assert.Equal(t, "60", r.RetryAfterSeconds())
	assert.Contains(t, err.Error(), "rule ratelimit.issue_create")
	u, _ := Peek("content_create", "u:7")
	assert.EqualValues(t, 1, u.Used, "the refused issue_create stops before content_create")

	assert.NoError(t, limit.CountIssue(ctx, 0), "userID 0 counts nothing")
	u, _ = Peek("issue_create", "u:0")
	assert.Zero(t, u.Used)

	fixed(t, map[string]any{
		registry.KeyRatelimitSecondaryEnabled:   false,
		registry.KeyRatelimitContentCreateLimit: int64(1), registry.KeyRatelimitContentCreateWindow: int64(60),
	})
	require.NoError(t, limit.CountContent(ctx, 8))
	require.NoError(t, limit.CountContent(ctx, 8), "secondary off skips content_create")

	fixed(t, map[string]any{registry.KeyRatelimitRepoCreateLimit: int64(3), registry.KeyRatelimitRepoCreateWindow: int64(60)})
	api, _ := contexttest.MockAPIContext(t, "POST /api/v1/user/repos")
	api.Resp.Header().Set("RateLimit-Remaining", "100")
	require.NoError(t, limit.CountRepo(api, 9, false))
	assert.Equal(t, "2", api.Resp.Header().Get("RateLimit-Remaining"))
	assert.Equal(t, "ratelimit.repo_create", api.Resp.Header().Get("RateLimit-Name"))
	api.Resp.Header().Set("RateLimit-Remaining", "0")
	api.Resp.Header().Set("RateLimit-Name", "ratelimit.api_user")
	require.NoError(t, limit.CountRepo(api, 9, false))
	assert.Equal(t, "ratelimit.api_user", api.Resp.Header().Get("RateLimit-Name"), "the lower remaining wins")
}

func TestSignInIndependentOfCounter(t *testing.T) {
	limit.SetCounter(nil)
	t.Cleanup(func() { limit.SetCounter(countCreate) })
	setup(t, SurfaceSignIn, 1, 2)
	require.NoError(t, CheckSignIn("1.2.3.4:5", "alice"))
	require.NoError(t, CheckSignIn("1.2.3.4:5", "alice"))
	var re *RefusedError
	require.ErrorAs(t, CheckSignIn("1.2.3.4:5", "alice"), &re)
}

func TestAPIUserIndependentOfCounter(t *testing.T) {
	limit.SetCounter(nil)
	t.Cleanup(func() { limit.SetCounter(countCreate) })
	setup(t, SurfaceAPIUser, 1, 2)
	require.NoError(t, Take(SurfaceAPIUser, "u:1"))
	require.NoError(t, Take(SurfaceAPIUser, "u:1"))
	var re *RefusedError
	require.ErrorAs(t, Take(SurfaceAPIUser, "u:1"), &re)
	assert.Equal(t, SurfaceAPIUser, re.Surface)
}
