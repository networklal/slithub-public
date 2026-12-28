// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package adminmode_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	auth_model "gitea.dev/models/auth"
	slithub_adminmode_model "gitea.dev/models/slithub/adminmode"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/session"
	auth_service "gitea.dev/services/auth"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	packages_service "gitea.dev/services/packages"
	"gitea.dev/services/slithub/adminmode"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func base(t *testing.T, path string) *context.Base {
	ctx, _ := contexttest.MockContext(t, path)
	return ctx.Base
}

// markGit runs the MarkGit marker of the Git smart-HTTP and LFS route groups on the request of b.
func markGit(b *context.Base) *context.Base {
	slithub_ratelimit.MarkGit()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), b.Req)
	return b
}

func sessionWith(t *testing.T, id int64) session.Store {
	s := session.NewMockMemStore("s")
	require.NoError(t, s.Set(session.KeySlithubSessionID, id))
	return s
}

func TestEffectiveUnchangedWhenModeOff(t *testing.T) {
	prepare(t)
	b := base(t, "/-/admin")
	admin := reload(t, 1)
	assert.Same(t, admin, adminmode.Effective(b, admin, nil)) // no mode row
	require.NoError(t, slithub_adminmode_model.SetModeRow(t.Context(), 1, false))
	got := adminmode.Effective(b, admin, nil)
	assert.True(t, got.IsAdmin)
	assert.Equal(t, true, b.Data["SlithubIsSiteAdmin"])
	assert.Nil(t, b.Data["SlithubAdminModeLocked"])
	b2 := base(t, "/")
	adminmode.Effective(b2, reload(t, 2), nil)
	assert.Nil(t, b2.Data["SlithubIsSiteAdmin"])
}

func TestEffectiveLockedKeepsSiteAdminFlag(t *testing.T) {
	prepare(t)
	require.NoError(t, slithub_adminmode_model.SetModeRow(t.Context(), 1, true))
	b := base(t, "/-/admin")
	admin := reload(t, 1)
	got := adminmode.Effective(b, admin, nil)
	assert.False(t, got.IsAdmin)
	assert.True(t, admin.IsAdmin, "the original is untouched")
	assert.Equal(t, true, b.Data["SlithubIsSiteAdmin"])
	assert.Equal(t, true, b.Data["SlithubAdminModeLocked"])
}

func TestEffectiveLocksSessionWithoutAdminSession(t *testing.T) {
	prepare(t)
	require.NoError(t, slithub_adminmode_model.SetModeRow(t.Context(), 1, true))
	assert.False(t, adminmode.Effective(base(t, "/-/admin"), reload(t, 1), sessionWith(t, 5)).IsAdmin)
	assert.False(t, adminmode.Effective(base(t, "/-/admin"), reload(t, 1), session.NewMockMemStore("x")).IsAdmin)
}

func TestEffectiveOpenAfterEnter(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	require.NoError(t, slithub_adminmode_model.SetModeRow(ctx, 1, true))
	sess := sessionWith(t, 6)
	require.NoError(t, adminmode.Enter(ctx, reload(t, 1), sess))
	assert.True(t, adminmode.Effective(base(t, "/-/admin"), reload(t, 1), sess).IsAdmin)
	assert.False(t, adminmode.Effective(base(t, "/-/admin"), reload(t, 1), sessionWith(t, 7)).IsAdmin, "another browser stays locked (D1)")
	assert.Len(t, events(t, adminmode.ActionSessionOpen), 1)
}

func TestEffectiveTokenNeedsAdminScope(t *testing.T) {
	prepare(t)
	require.NoError(t, slithub_adminmode_model.SetModeRow(t.Context(), 1, true))
	b := base(t, "/api/v1/admin/users")
	b.Data["ApiTokenScope"] = auth_model.AccessTokenScopeReadUser
	assert.False(t, adminmode.Effective(b, reload(t, 1), nil).IsAdmin)
	b = base(t, "/api/v1/admin/users")
	b.Data["ApiTokenScope"] = auth_model.AccessTokenScopeReadAdmin
	assert.True(t, adminmode.Effective(b, reload(t, 1), nil).IsAdmin)
	assert.False(t, adminmode.MayLeave(b), "read:admin may not leave the mode")
	b.Data["ApiTokenScope"] = auth_model.AccessTokenScopeWriteAdmin
	assert.True(t, adminmode.MayLeave(b))
}

func TestEffectiveGitBasicUnchanged(t *testing.T) {
	prepare(t)
	require.NoError(t, slithub_adminmode_model.SetModeRow(t.Context(), 1, true))
	b := markGit(base(t, "/user2/repo1.git/info/refs"))
	b.Data["AuthedMethod"] = "basic"
	assert.True(t, adminmode.Effective(b, reload(t, 1), nil).IsAdmin)
	b = base(t, "/api/v1/admin/users")
	b.Data["AuthedMethod"] = "basic"
	assert.False(t, adminmode.Effective(b, reload(t, 1), nil).IsAdmin, "Basic with a password on the API is locked")
}

func TestLockedCopyNeverWritten(t *testing.T) {
	prepare(t)
	require.NoError(t, slithub_adminmode_model.SetModeRow(t.Context(), 1, true))
	c := adminmode.Effective(base(t, "/"), reload(t, 1), nil)
	require.False(t, c.IsAdmin)
	require.NoError(t, user_service.UpdateUser(t.Context(), c, &user_service.UpdateOptions{Language: optional.Some("de-DE")}))
	u := reload(t, 1)
	assert.True(t, u.IsAdmin)
	assert.Equal(t, "de-DE", u.Language)
}

// X12a 4.2 (D-102): the package router applies the mode without the D5 Git exemption; D4 still unlocks.
func TestEffectivePackageIgnoresGitExemption(t *testing.T) {
	prepare(t)
	require.NoError(t, slithub_adminmode_model.SetModeRow(t.Context(), 1, true))
	for _, path := range []string{"/v2/", "/api/packages/u/generic/p/1/f"} {
		b := markGit(base(t, path)) // even a Git-marked request gets no D5 exemption here
		b.Data["AuthedMethod"] = "basic"
		assert.False(t, adminmode.EffectivePackage(b, reload(t, 1), nil).IsAdmin, path)
	}
	b := markGit(base(t, "/v2/")) // D5 of Effective covers the MarkGit groups only (X13 4.7)
	b.Data["AuthedMethod"] = "basic"
	assert.True(t, adminmode.Effective(b, reload(t, 1), nil).IsAdmin, "D5 unchanged for Effective")
	b = base(t, "/v2/")
	b.Data["AuthedMethod"] = "basic"
	b.Data["ApiTokenScope"] = auth_model.AccessTokenScope(auth_model.AccessTokenScopeReadAdmin + "," + auth_model.AccessTokenScopeReadPackage)
	assert.True(t, adminmode.EffectivePackage(b, reload(t, 1), nil).IsAdmin, "D4")
}

// SEC-X12a1: a locked administrator signs in to /v2/token with password Basic; the minted JWT must not unlock
// administrator mode on the later Bearer requests.
func TestPackageTokenFromLockedRequestStaysLocked(t *testing.T) {
	prepare(t)
	require.NoError(t, slithub_adminmode_model.SetModeRow(t.Context(), 1, true))

	b := base(t, "/v2/token")
	b.Data["AuthedMethod"] = auth_service.BasicMethodName
	b.Data["LoginMethod"] = auth_service.BasicMethodName
	assert.False(t, adminmode.EffectivePackage(b, reload(t, 1), nil).IsAdmin)
	scope := adminmode.PackageTokenScope(b.Data, auth_service.GetAccessScope(b))
	has, err := scope.HasScope(auth_model.AccessTokenScopeReadAdmin)
	require.NoError(t, err)
	assert.False(t, has)
	has, err = scope.HasScope(auth_model.AccessTokenScopeWritePackage)
	require.NoError(t, err)
	assert.True(t, has)

	token, err := packages_service.CreateAuthorizationToken(reload(t, 1), scope)
	require.NoError(t, err)
	meta, err := packages_service.ParseAuthorizationToken(token)
	require.NoError(t, err)
	bearer := base(t, "/v2/u/img/manifests/latest")
	bearer.Data["AuthedMethod"] = "packages"
	bearer.Data["ApiTokenScope"] = meta.Scope // as routers/api/packages/auth.go Auth.Verify sets it
	assert.False(t, adminmode.EffectivePackage(bearer, reload(t, 1), nil).IsAdmin)

	// unlocked requests keep their scope (D4 through a read:admin token still unlocks the Bearer requests)
	admin := auth_model.AccessTokenScope(auth_model.AccessTokenScopeReadAdmin + "," + auth_model.AccessTokenScopeWritePackage)
	assert.Equal(t, admin, adminmode.PackageTokenScope(map[string]any{}, admin))
	assert.Equal(t, auth_model.AccessTokenScopeAll, adminmode.PackageTokenScope(map[string]any{}, auth_model.AccessTokenScopeAll))
}

// TestUnlockedOnlyOnGitRoutes: D5 as narrowed by X13 4.7 (D-101): only the MarkGit groups, after the D4 scope check.
func TestUnlockedOnlyOnGitRoutes(t *testing.T) {
	prepare(t)
	require.NoError(t, slithub_adminmode_model.SetModeRow(t.Context(), 1, true))
	req := func(path string, git bool, scope auth_model.AccessTokenScope) *context.Base {
		b := base(t, path)
		if git {
			markGit(b)
		}
		b.Data["AuthedMethod"] = "basic"
		if scope != "" {
			b.Data["ApiTokenScope"] = scope
		}
		return b
	}
	assert.True(t, adminmode.Effective(req("/u/r.git/info/refs", true, ""), reload(t, 1), nil).IsAdmin, "BR-IAM-06-018 password Basic on a Git route")
	assert.False(t, adminmode.Effective(req("/u/r", false, ""), reload(t, 1), nil).IsAdmin, "BR-IAM-06-018 a repository page is locked")
	assert.False(t, adminmode.Effective(req("/-/audit/logs", false, ""), reload(t, 1), nil).IsAdmin, "BR-IAM-06-018 the audit log is locked")
	assert.False(t, adminmode.Effective(req("/u/r.git/info/refs", true, auth_model.AccessTokenScopeReadRepository), reload(t, 1), nil).IsAdmin, "BR-IAM-06-018 a token without read:admin is locked on Git too")
	assert.True(t, adminmode.Effective(req("/u/r.git/info/refs", true, auth_model.AccessTokenScopeReadAdmin), reload(t, 1), nil).IsAdmin, "read:admin unlocks")
}

// TestEffectivePackageLocksRegistryToken: a registry token never unlocks the mode by its scope (X13 4.18, A-145 (2)).
func TestEffectivePackageLocksRegistryToken(t *testing.T) {
	prepare(t)
	b := base(t, "/v2/u/img/manifests/latest")
	b.Data["AuthedMethod"] = "packages"
	b.Data["ApiTokenScope"] = auth_model.AccessTokenScopeAll
	assert.True(t, adminmode.EffectivePackage(b, reload(t, 1), nil).IsAdmin, "mode off: unchanged")
	require.NoError(t, slithub_adminmode_model.SetModeRow(t.Context(), 1, true))
	b = base(t, "/v2/u/img/manifests/latest")
	b.Data["AuthedMethod"] = "packages"
	b.Data["ApiTokenScope"] = auth_model.AccessTokenScopeAll
	assert.False(t, adminmode.EffectivePackage(b, reload(t, 1), nil).IsAdmin, "BR-IAM-06-018 a registry token is locked while the mode is on")
}
