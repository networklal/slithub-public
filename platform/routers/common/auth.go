// Copyright 2022 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package common

import (
	slithub_userclass_model "gitea.dev/models/slithub/userclass" // slithub: BR-IAM-04-025
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/web/middleware"
	auth_service "gitea.dev/services/auth"
	"gitea.dev/services/context"
	slithub_adminmode "gitea.dev/services/slithub/adminmode" // slithub: BR-IAM-06-018
)

type AuthResult struct {
	Doer        *user_model.User
	IsBasicAuth bool
}

func AuthShared(ctx *context.Base, sessionStore auth_service.SessionStore, authMethod auth_service.Method) (ar AuthResult, err error) {
	ar.Doer, err = authMethod.Verify(ctx.Req, ctx.Resp, ctx, sessionStore)
	if err != nil {
		return ar, err
	}
	ar.Doer = slithub_userclass_model.Effective(ctx, ar.Doer)         // slithub: BR-IAM-04-025
	ar.Doer = slithub_adminmode.Effective(ctx, ar.Doer, sessionStore) // slithub: BR-IAM-06-018
	if ar.Doer != nil {
		if ctx.Locale.Language() != ar.Doer.Language {
			ctx.Locale = middleware.Locale(ctx.Resp, ctx.Req)
		}
		ar.IsBasicAuth = ctx.Data["AuthedMethod"] == auth_service.BasicMethodName

		ctx.Data["IsSigned"] = true
		ctx.Data[middleware.ContextDataKeySignedUser] = ar.Doer
		ctx.Data["SignedUserID"] = ar.Doer.ID
		ctx.Data["IsAdmin"] = ar.Doer.IsAdmin

		if sessionStore != nil {
			if uid := auth_service.ImpersonatorUserID(sessionStore); uid != 0 {
				impersonator, err := user_model.GetUserByID(ctx, uid)
				if err != nil {
					// the session stays usable, but audit events must not silently lose the admin behind it
					log.Error("Unable to resolve impersonator %d: %v", uid, err)
				} else {
					ctx.Data[middleware.ContextDataKeyImpersonator] = impersonator
				}
			}
		}
	} else {
		ctx.Data["SignedUserID"] = int64(0)
	}
	return ar, nil
}

// VerifyOptions contains required or check options
type VerifyOptions struct {
	SignInRequired               bool
	SignOutRequired              bool
	AdminRequired                bool
	DisableCrossOriginProtection bool
}

func CheckSignedInUser(doer *user_model.User, sess session.Store) (ret struct {
	NeedActivateAccount bool
	LoginIsProhibited   bool
	NeedChangePassword  bool
},
) {
	ret.NeedActivateAccount = !doer.IsActive && setting.Service.RegisterEmailConfirm
	ret.LoginIsProhibited = !doer.IsActive || doer.ProhibitLogin
	isImpersonated := sess != nil && context.IsDoerSessionImpersonated(sess)
	ret.NeedChangePassword = doer.MustChangePassword && !isImpersonated && !doer.IsTypeBot()
	return ret
}
