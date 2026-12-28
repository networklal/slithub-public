// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/services/contexttest"
	slithub_auth "gitea.dev/services/slithub/auth"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHoldForCap(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx, _ := contexttest.MockContext(t, "user/sign_up")
	u := &user_model.User{ID: 9101, IsActive: false}
	assert.False(t, HoldForCap(ctx, u), "flag absent")
	assert.False(t, hasRow(t, "slithub_pending_signup", "user_id", 9101))

	ctx.Data["SlithubCapHeld"] = true
	assert.True(t, HoldForCap(ctx, u))
	assert.True(t, hasRow(t, "slithub_pending_signup", "user_id", 9101))
}

func TestParseExpiry(t *testing.T) {
	assert.Nil(t, ParseExpiry(""))
	assert.Nil(t, ParseExpiry("2026-13-40"))
	e := ParseExpiry("2026-12-01")
	require.NotNil(t, e)
	assert.Equal(t, "2026-12-01T23:59:59Z", e.Format("2006-01-02T15:04:05Z07:00"))
}

func hasRow(t *testing.T, table, col string, id int64) bool {
	ok, err := db.GetEngine(t.Context()).Table(table).Where(col+" = ?", id).Exist()
	require.NoError(t, err)
	return ok
}

func TestFormExpiry(t *testing.T) {
	ctx, resp := contexttest.MockContext(t, "POST /user/settings/keys")
	e, ok := FormExpiry(ctx, "")
	assert.True(t, ok)
	assert.Nil(t, e)
	e, ok = FormExpiry(ctx, "2026-12-01")
	assert.True(t, ok)
	require.NotNil(t, e)
	assert.False(t, ctx.Written())
	_, ok = FormExpiry(ctx, "2026-13-45")
	assert.False(t, ok)
	assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
	assert.Contains(t, resp.Body.String(), "slithub.identity.expiry_format")
}

func TestGitSessionPostConsultsSigninBucket(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitSignInBurst, Value: int64(1)},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitSignInPerMinute, Value: int64(1)},
	})
	t.Cleanup(func() { registry.Replace(nil) })
	post := func() *httptest.ResponseRecorder {
		ctx, resp := contexttest.MockContext(t, "POST /user/settings/security/git_session")
		contexttest.LoadUser(t, ctx, 8)
		web.SetForm(ctx, &GitSessionForm{Passcode: "000000"})
		GitSessionPost(ctx)
		return resp
	}
	assert.Equal(t, http.StatusSeeOther, post().Code, "a wrong code is refused by the form and counted")
	resp := post()
	assert.Equal(t, http.StatusTooManyRequests, resp.Code, "the next attempt meets the empty bucket")
	assert.Contains(t, resp.Body.String(), "rule ratelimit.signin")
}

func TestWithSignInLimitRefundsRefusals(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitSignInBurst, Value: int64(1)}})
	t.Cleanup(func() { registry.Replace(nil) })
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	run := func(addr string, check func() (bool, error)) {
		ctx, _ := contexttest.MockContext(t, "user/settings/security")
		ctx.Doer = doer
		ctx.Req.RemoteAddr = addr + ":1234"
		_, _ = WithSignInLimit(ctx, check)
	}
	run("192.0.2.91", func() (bool, error) { return false, slithub_auth.ErrLastFactorRequired })
	assert.NoError(t, slithub_ratelimit.CheckSignIn("192.0.2.91:1234", doer.Name), "a last-factor refusal gives the token back")
	run("192.0.2.92", func() (bool, error) { return false, util.NewNotExistErrorf("no such key") })
	assert.NoError(t, slithub_ratelimit.CheckSignIn("192.0.2.92:1234", doer.Name), "a not-found refusal gives the token back")
	run("192.0.2.93", func() (bool, error) { return false, nil })
	assert.Error(t, slithub_ratelimit.CheckSignIn("192.0.2.93:1234", doer.Name), "a wrong proof keeps the token")
}

// TestTokenExpiryHelp (X14-09, BR-ADMIN-01-021 #7): the help states the personal rule in force.
func TestTokenExpiryHelp(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	help := func(required bool, days int64) string {
		registry.Replace([]registry.Value{
			{ScopeKind: registry.ScopeInstance, Key: registry.KeyTokenExpiryRequired, Value: required},
			{ScopeKind: registry.ScopeInstance, Key: registry.KeyTokenMaxLifetimeDays, Value: days},
		})
		ctx, _ := contexttest.MockContext(t, "/user/settings/applications")
		return TokenExpiryHelp(ctx, owner)
	}
	h := help(true, 30)
	assert.Contains(t, h, "slithub.identity.expiry_help_required")
	assert.Contains(t, h, "slithub.identity.expiry_help_max:30")
	h = help(false, 30)
	assert.Contains(t, h, "slithub.identity.expiry_help_optional")
	assert.Contains(t, h, "slithub.identity.expiry_help_aged:30")
	h = help(false, 0)
	assert.Contains(t, h, "slithub.identity.expiry_help_none")
	assert.NotContains(t, h, "expiry_help_max")
}
