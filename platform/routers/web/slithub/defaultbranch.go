// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	slithub_defaultbranch "gitea.dev/services/slithub/defaultbranch"
	slithub_setting "gitea.dev/services/slithub/setting"
)

const defaultBranchField = "slithub_default_branch"

// defaultBranchScope is the group's own scope: without ancestors, so no parent row applies (BR-REPO-03-011 Rule 2).
func defaultBranchScope(ctx *context.Context) registry.Scope {
	id := ctx.Org.Organization.ID
	return registry.Scope{Kind: registry.ScopeOrg, ID: id, OrgID: id}
}

func ownRow(s registry.Scope) string {
	if cur := registry.Resolve(registry.KeyRepoDefaultBranch, s).Current; cur != nil {
		v, _ := cur.Value.(string)
		return v
	}
	return ""
}

func defaultBranchData(ctx *context.Context, own string) {
	name, enforced := slithub_defaultbranch.Instance()
	ctx.Data["SlithubDefaultBranch"] = own
	ctx.Data["SlithubDefaultBranchFallback"] = name
	ctx.Data["SlithubDefaultBranchEnforced"] = enforced
}

// DefaultBranchOrgData fills the field of the group settings page.
func DefaultBranchOrgData(ctx *context.Context) {
	defaultBranchData(ctx, ownRow(defaultBranchScope(ctx)))
}

// SaveDefaultBranchOrg stores a changed group value; on a refusal it flashes the rule and returns true.
func SaveDefaultBranchOrg(ctx *context.Context) bool {
	s := defaultBranchScope(ctx)
	v := ctx.Req.Form.Get(defaultBranchField)
	if !ctx.Req.Form.Has(defaultBranchField) || v == ownRow(s) {
		return false
	}
	var err error
	if v == "" {
		err = slithub_setting.Unset(ctx, ctx.Doer, s, registry.KeyRepoDefaultBranch)
	} else {
		_, err = slithub_setting.Set(ctx, ctx.Doer, s, registry.KeyRepoDefaultBranch, v)
	}
	if err == nil {
		return false
	}
	if flashRefusal(ctx, err, "SaveDefaultBranchOrg") {
		ctx.Redirect(ctx.Org.OrgLink + "/settings")
	}
	return true
}

// DefaultBranchUserData fills the field of the profile page.
func DefaultBranchUserData(ctx *context.Context) {
	own, err := slithub_defaultbranch.UserValue(ctx, ctx.Doer.ID)
	if err != nil {
		ctx.ServerError("DefaultBranchUserData", err)
		return
	}
	defaultBranchData(ctx, own)
}

// SaveDefaultBranchUser stores a changed user value; on a refusal it flashes the rule and returns true.
func SaveDefaultBranchUser(ctx *context.Context) bool {
	if !ctx.Req.Form.Has(defaultBranchField) {
		return false
	}
	v := ctx.Req.Form.Get(defaultBranchField)
	own, err := slithub_defaultbranch.UserValue(ctx, ctx.Doer.ID)
	if err != nil {
		ctx.ServerError("SaveDefaultBranchUser", err)
		return true
	}
	if v == own { // an unchanged field never refuses the save of a locked profile
		return false
	}
	err = slithub_defaultbranch.SetUserValue(ctx, ctx.Doer, v)
	if err == nil {
		return false
	}
	if flashRefusal(ctx, err, "SaveDefaultBranchUser") {
		ctx.Redirect(setting.AppSubURL + "/user/settings")
	}
	return true
}

// DefaultBranchAdminForm is the administrator section of the configuration settings page.
type DefaultBranchAdminForm struct {
	middleware.FormDefaultValidator
	DefaultBranch string `form:"default_branch" binding:"MaxSize(255)"`
	Enforce       bool   `form:"enforce"`
}

// DefaultBranchAdminData fills the administrator section.
func DefaultBranchAdminData(ctx *context.Context) {
	s := slithub_setting.ScopeInstance()
	_, enforced := slithub_defaultbranch.Instance()
	ctx.Data["SlithubDefaultBranchAdmin"] = map[string]any{"Value": ownRow(s), "Ini": setting.Repository.DefaultBranch, "Enforced": enforced}
}

// DefaultBranchAdminPost saves the instance value and its lock. A refused name changes neither.
func DefaultBranchAdminPost(ctx *context.Context) {
	form := web.GetForm[*DefaultBranchAdminForm](ctx)
	back := setting.AppSubURL + "/-/admin/config/settings"
	if ctx.HasError() {
		ctx.Flash.Error(ctx.GetErrMsg())
		ctx.Redirect(back)
		return
	}
	if err := saveDefaultBranchAdmin(ctx, form); err != nil {
		if !flashRefusal(ctx, err, "DefaultBranchAdminPost") {
			return
		}
	} else {
		ctx.Flash.Success(ctx.Tr("slithub.defaultbranch.saved"))
	}
	ctx.Redirect(back)
}

func saveDefaultBranchAdmin(ctx *context.Context, form *DefaultBranchAdminForm) error {
	s, key := slithub_setting.ScopeInstance(), registry.KeyRepoDefaultBranch
	var err error
	if form.DefaultBranch == "" {
		err = slithub_setting.Unset(ctx, ctx.Doer, s, key)
	} else {
		_, err = slithub_setting.Set(ctx, ctx.Doer, s, key, form.DefaultBranch)
	}
	if err != nil {
		return err
	}
	if form.Enforce {
		_, err = slithub_setting.Lock(ctx, ctx.Doer, s, key)
	} else if _, enforced := slithub_defaultbranch.Instance(); enforced {
		_, err = slithub_setting.Unlock(ctx, ctx.Doer, s, key)
	}
	return err
}
