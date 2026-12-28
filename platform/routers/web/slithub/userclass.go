// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/context"
	slithub_userclass "gitea.dev/services/slithub/userclass"
)

// AdminUserClassData puts the class of u on the admin user edit page; false after a server error (BR-IAM-04-026).
func AdminUserClassData(ctx *context.Context, u *user_model.User) bool {
	class, bySource, err := slithub_userclass_model.Class(ctx, u)
	if err != nil {
		ctx.ServerError("slithub userclass.Class", err)
		return false
	}
	ctx.Data["SlithubIsAuditor"] = class == slithub_userclass_model.ClassAuditor
	key := "slithub.userclass." + class
	switch {
	case bySource:
		key = "slithub.userclass.external_by_source"
	case class == slithub_userclass_model.ClassAuditor:
		key = "slithub.userclass.auditor_name"
	}
	ctx.Data["SlithubUserClass"] = key
	return true
}

// CheckAdminUserClass refuses the Auditor checkbox with restricted or administrator before upstream UpdateUser; true
// when it answered (flashed and redirected to the edit page).
func CheckAdminUserClass(ctx *context.Context, restricted, admin bool, userLink string) bool {
	auditor := ctx.FormBool("slithub_auditor")
	editLink := userLink + "/edit"
	if auditor && restricted {
		ctx.Flash.Error(ctx.Tr("slithub.userclass.conflict"))
		ctx.Redirect(editLink)
		return true
	}
	if auditor && admin {
		ctx.Flash.Error(ctx.Tr("slithub.userclass.admin_auditor"))
		ctx.Redirect(editLink)
		return true
	}
	return false
}

// ApplyAdminUserClass applies the Auditor checkbox of the admin user edit form after upstream UpdateUser succeeded
// (X11-12); true when it answered (a service error flashed and redirected to the edit page).
func ApplyAdminUserClass(ctx *context.Context, u *user_model.User, userLink string) bool {
	auditor := ctx.FormBool("slithub_auditor")
	editLink := userLink + "/edit"
	cur, err := slithub_userclass_model.GetClass(ctx, u.ID)
	if err != nil {
		ctx.ServerError("slithub userclass.GetClass", err)
		return true
	}
	isAuditor := cur == slithub_userclass_model.ClassAuditor
	var target string
	switch {
	case auditor && !isAuditor:
		target = slithub_userclass_model.ClassAuditor
	case !auditor && isAuditor:
		target = slithub_userclass_model.ClassInternal
	default:
		return false
	}
	if err := slithub_userclass.SetClass(ctx, ctx.Doer, u, target); err != nil {
		ctx.Flash.Error(err.Error())
		ctx.Redirect(editLink)
		return true
	}
	return false
}
