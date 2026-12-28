// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"sync"

	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/routers/common"
	auth_service "gitea.dev/services/auth"
	"gitea.dev/services/context"
)

var (
	sessionerOnce sync.Once
	sessioner     func(http.Handler) http.Handler
)

// SessionRead signs a REST read in from the browser session (BR-API-04-024 #1, contract S43 section 4): only when no
// other method signed the request in, the method is GET or HEAD, no Authorization header is sent and the session
// cookie is present. Writes with only a cookie stay unauthenticated (no CSRF surface).
// Session reads are disabled while CORS is enabled and allows credentials. The pattern is the GraphQL one
// (routers/api/graphql/graphql.go authenticate).
func SessionRead(ctx *context.APIContext) {
	if setting.CORSConfig.Enabled && setting.CORSConfig.AllowCredentials {
		return
	}
	if ctx.IsSigned || (ctx.Req.Method != http.MethodGet && ctx.Req.Method != http.MethodHead) || ctx.Req.Header.Get("Authorization") != "" {
		return
	}
	if c, err := ctx.Req.Cookie(setting.SessionConfig.CookieName); err != nil || c.Value == "" {
		return
	}
	sessionerOnce.Do(func() { sessioner = common.MustInitSessioner() })
	sessioner(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		sess := session.GetContextSession(req)
		if sess == nil {
			return
		}
		ar, err := common.AuthShared(ctx.Base, sess, auth_service.NewGroup(&auth_service.Session{}))
		if err != nil || ar.Doer == nil {
			return
		}
		check := common.CheckSignedInUser(ar.Doer, sess)
		if check.LoginIsProhibited || check.NeedActivateAccount || check.NeedChangePassword {
			return
		}
		ctx.Doer = ar.Doer
		ctx.IsSigned = true
	})).ServeHTTP(ctx.Resp, ctx.Req)
}
