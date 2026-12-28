// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package adminmode

import (
	"time"

	auth_model "gitea.dev/models/auth"
	slithub_adminmode_model "gitea.dev/models/slithub/adminmode"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/session"
	"gitea.dev/services/context"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
)

// Data keys set by Effective.
const (
	DataSiteAdmin = "SlithubIsSiteAdmin"
	DataLocked    = "SlithubAdminModeLocked"
)

// Effective returns u, or a shallow copy with IsAdmin false when u is an administrator with the mode on whose
// request no open administrator session or admin-scoped token covers (4.4). The copy is never written; a read
// error locks (fail closed).
func Effective(ctx *context.Base, u *user_model.User, sess session.Store) *user_model.User {
	return effective(ctx, u, sess, true)
}

// EffectivePackage is Effective for the package and container registry: their clients are not Git clients, so the
// D5 exemption does not apply there (contract X12a 4.2, D-102); D4 and the administrator session still unlock.
func EffectivePackage(ctx *context.Base, u *user_model.User, sess session.Store) *user_model.User {
	return effective(ctx, u, sess, false)
}

func effective(ctx *context.Base, u *user_model.User, sess session.Store, gitExempt bool) *user_model.User {
	if u == nil || !u.IsAdmin {
		return u
	}
	ctx.Data[DataSiteAdmin] = true
	on, err := slithub_adminmode_model.ModeEnabled(ctx, u.ID)
	if err != nil {
		log.Error("adminmode: reading the mode of user %d failed, locking: %v", u.ID, err)
	} else if !on || unlocked(ctx, u, sess, gitExempt) {
		return u
	}
	ctx.Data[DataLocked] = true
	c := *u
	c.IsAdmin = false
	return &c
}

// registryTokenMethod is the Name() of the package registry Auth (routers/api/packages/auth.go:22): a registry token
// keeps the scope it was minted with for 24 hours, so it never unlocks the mode (contract X13 4.18, A-145 (2)).
const registryTokenMethod = "packages"

func unlocked(ctx *context.Base, u *user_model.User, sess session.Store, gitExempt bool) bool {
	method, _ := ctx.Data["AuthedMethod"].(string)
	if !gitExempt && method == registryTokenMethod {
		return false // a registry client has no web session either
	}
	if scope, ok := ctx.Data["ApiTokenScope"].(auth_model.AccessTokenScope); ok {
		has, err := scope.HasScope(auth_model.AccessTokenScopeReadAdmin)
		return err == nil && has // D4, before D5: any other token acts as a plain user everywhere
	}
	if gitExempt && slithub_ratelimit.IsGitRoute(ctx.Req) && (method == "basic" || method == "oauth2") {
		return true // Git smart-HTTP and LFS client access is not protected by this mode (D5 as narrowed by X13 4.7)
	}
	if sess == nil {
		return false
	}
	sid, ok := sess.Get(session.KeySlithubSessionID).(int64)
	if !ok || sid == 0 {
		return false
	}
	started, has, err := slithub_adminmode_model.SessionStart(ctx, u.ID, sid)
	if err != nil {
		log.Error("adminmode: reading the administrator session of user %d failed, locking: %v", u.ID, err)
		return false
	}
	return has && slithub_adminmode_model.IsOpen(started, time.Now())
}

// PackageTokenScope returns the scope a package registry token (container /v2/token, conan authenticate) is minted
// with. A locked request (password Basic or OAuth2 without an admin scope) falls back to scope "all" upstream; a
// token carrying that would unlock administrator mode on every later Bearer request through D4. Such a token gets the
// package scopes only (contract X12a 4.2, D-102).
func PackageTokenScope(data map[string]any, scope auth_model.AccessTokenScope) auth_model.AccessTokenScope {
	if locked, _ := data[DataLocked].(bool); !locked {
		return scope
	}
	if has, err := scope.HasScope(auth_model.AccessTokenScopeReadAdmin); err == nil && !has {
		return scope
	}
	return auth_model.AccessTokenScope(auth_model.AccessTokenScopeReadPackage + "," + auth_model.AccessTokenScopeWritePackage)
}

// MayLeave reports whether the request may turn administrator mode off (D6).
func MayLeave(ctx *context.Base) bool {
	if locked, _ := ctx.Data[DataLocked].(bool); locked {
		return false
	}
	if scope, ok := ctx.Data["ApiTokenScope"].(auth_model.AccessTokenScope); ok {
		has, err := scope.HasScope(auth_model.AccessTokenScopeWriteAdmin)
		return err == nil && has
	}
	return true
}
