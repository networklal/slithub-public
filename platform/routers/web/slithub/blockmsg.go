// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"

	user_model "gitea.dev/models/user"
	"gitea.dev/services/context"
	slithub_adminmode "gitea.dev/services/slithub/adminmode"
)

const formBlockMessage = "slithub_block_message"

// EditUserBlockMessage puts the block message of the edited user on the admin user edit page (4.1).
func EditUserBlockMessage(ctx *context.Context) {
	if u, ok := ctx.Data["User"].(*user_model.User); ok {
		ctx.Data["SlithubUserBlockMessage"] = slithub_adminmode.BlockMessage(ctx, u.ID)
	}
}

// ApplyAdminBlockMessage saves the block message field of the admin user edit form; true when it answered (a
// refusal flashed and redirected to the edit page) (4.1).
func ApplyAdminBlockMessage(ctx *context.Context, u *user_model.User, userLink string) bool {
	if _, has := ctx.Req.PostForm[formBlockMessage]; !has {
		return false
	}
	err := slithub_adminmode.SetBlockMessage(ctx, ctx.Doer, u, ctx.Req.PostForm.Get(formBlockMessage))
	if err == nil {
		return false
	}
	var e *slithub_adminmode.Error
	if !errors.As(err, &e) {
		ctx.ServerError("slithub adminmode.SetBlockMessage", err)
		return true
	}
	ctx.Flash.Error(e.Error())
	ctx.Redirect(userLink + "/edit")
	return true
}

// BlockMessageFor puts the block message of uid on the prohibit-login page (4.2).
func BlockMessageFor(ctx *context.Context, uid int64) {
	if msg := slithub_adminmode.BlockMessage(ctx, uid); msg != "" {
		ctx.Data["SlithubBlockMessage"] = msg
	}
}

// BlockMessageForErr puts the block message of the account of an ErrUserProhibitLogin on the page (4.2).
func BlockMessageForErr(ctx *context.Context, err error) {
	var e user_model.ErrUserProhibitLogin
	if errors.As(err, &e) {
		BlockMessageFor(ctx, e.UID)
	}
}
