// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"fmt"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_signin "gitea.dev/services/slithub/signin"
)

// AdminUserSignInData puts the sign-in lock and the addresses of u on the admin user page; false after a server
// error (A-45, BR-IAM-01-018).
func AdminUserSignInData(ctx *context.Context, u *user_model.User) bool {
	until, locked, err := slithub_signin.LockedUntil(ctx, u)
	if err != nil {
		ctx.ServerError("slithub LockedUntil", err)
		return false
	}
	if locked {
		ctx.Data["SlithubLockedUntil"] = until
	}
	emails, err := user_model.GetEmailAddresses(ctx, u.ID)
	if err != nil {
		ctx.ServerError("GetEmailAddresses", err)
		return false
	}
	ctx.Data["SlithubEmails"] = emails
	return true
}

// adminUser loads the {userid} user, answering 404 for an unknown one; nil when done.
func adminUser(ctx *context.Context) *user_model.User {
	u, err := user_model.GetUserByID(ctx, ctx.PathParamInt64("userid"))
	if user_model.IsErrUserNotExist(err) {
		ctx.NotFound(nil)
		return nil
	} else if err != nil {
		ctx.ServerError("GetUserByID", err)
		return nil
	}
	return u
}

func adminUserLink(u *user_model.User) string {
	return fmt.Sprintf("%s/-/admin/users/%d/edit", setting.AppSubURL, u.ID)
}

// AdminUnlockUser unlocks the account of {userid} (A-45).
func AdminUnlockUser(ctx *context.Context) {
	u := adminUser(ctx)
	if u == nil {
		return
	}
	switch err := slithub_signin.Unlock(ctx, ctx.Doer, u); {
	case errors.Is(err, slithub_signin.ErrNotLocked):
		ctx.Flash.Error(ctx.Tr("slithub.admin.unlock_not_locked"))
	case err != nil:
		ctx.ServerError("slithub Unlock", err)
		return
	default:
		ctx.Flash.Success(ctx.Tr("slithub.admin.unlock_success"))
	}
	ctx.Redirect(adminUserLink(u))
}

// AdminReleaseEmail releases the form's address from the account of {userid} (BR-IAM-01-018).
func AdminReleaseEmail(ctx *context.Context) {
	u := adminUser(ctx)
	if u == nil {
		return
	}
	if err := slithub_signin.ReleaseEmail(ctx, ctx.Doer, u, ctx.FormTrim("email")); errors.Is(err, util.ErrInvalidArgument) || errors.Is(err, util.ErrNotExist) {
		ctx.Flash.Error(err.Error()) // the rule text
	} else if err != nil {
		log.Error("slithub ReleaseEmail of user %d: %v", u.ID, err)
		ctx.Flash.Error(ctx.Tr("slithub.admin.release_email_err"))
	} else {
		ctx.Flash.Success(ctx.Tr("slithub.admin.release_email_success"))
	}
	ctx.Redirect(adminUserLink(u))
}
