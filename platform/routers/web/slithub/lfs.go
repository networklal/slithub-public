// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_lfspolicy "gitea.dev/services/slithub/lfspolicy"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// lfsFormField marks a settings post that carried the LFS boxes; without it an unchecked box means nothing.
const lfsFormField = "slithub_lfs_form"

// repoLFSState reads what the settings page shows and a save may change.
func repoLFSState(ctx *context.Context, repo *repo_model.Repository) (s registry.Scope, eff registry.Effective, userOff bool, err error) {
	s, err = slithub_setting.ScopeOfRepo(ctx, repo)
	if err != nil {
		return s, eff, false, err
	}
	eff = registry.Resolve(registry.KeyLFSEnabled, s)
	if !repo.Owner.IsOrganization() {
		var on bool
		on, err = slithub_lfspolicy.UserEnabled(ctx, repo.Owner)
		userOff = !on
	}
	return s, eff, userOff, err
}

// RepoLFSData sets the LFS box of the repository settings page.
func RepoLFSData(ctx *context.Context) {
	if !setting.LFS.StartServer {
		return
	}
	s, eff, userOff, err := repoLFSState(ctx, ctx.Repo.Repository)
	if err != nil {
		ctx.ServerError("RepoLFSData", err)
		return
	}
	ctx.Data["SlithubLFS"] = map[string]any{
		"Checked": !userOff && eff.Value == true, "UserOff": userOff, "Locked": slithub_lfspolicy.LockedAbove(eff, s),
	}
}

// SaveRepoLFS stores a changed LFS box of the repository. On a refusal it flashes the rule, redirects and returns true.
func SaveRepoLFS(ctx *context.Context, repo *repo_model.Repository) bool {
	if !setting.LFS.StartServer || ctx.FormString(lfsFormField) != "1" {
		return false
	}
	s, eff, userOff, err := repoLFSState(ctx, repo)
	if err != nil {
		ctx.ServerError("SaveRepoLFS", err)
		return true
	}
	if userOff || slithub_lfspolicy.LockedAbove(eff, s) {
		return false // the box was disabled; a stale page writes nothing
	}
	want := ctx.FormBool("slithub_lfs_enabled")
	write, err := slithub_lfspolicy.Decide(want, eff, s)
	if err == nil && write {
		_, err = slithub_setting.Set(ctx, ctx.Doer, s, registry.KeyLFSEnabled, want)
	}
	return lfsSaveRefused(ctx, err, repo.Link()+"/settings")
}

// OrgLFSData sets the LFS boxes of the organisation settings page.
func OrgLFSData(ctx *context.Context) {
	if !setting.LFS.StartServer {
		return
	}
	s := slithub_setting.ScopeOfOrg(ctx.Org.Organization.AsUser())
	eff := registry.Resolve(registry.KeyLFSEnabled, s)
	ctx.Data["SlithubLFS"] = map[string]any{
		"Checked": eff.Value == true, "Locked": slithub_lfspolicy.LockedAbove(eff, s),
		"Enforced": eff.Current != nil && eff.Current.Locked,
	}
}

// SaveOrgLFS stores a changed value and enforce box of the organisation; as SaveRepoLFS.
func SaveOrgLFS(ctx *context.Context) bool {
	if !setting.LFS.StartServer || ctx.FormString(lfsFormField) != "1" {
		return false
	}
	s := slithub_setting.ScopeOfOrg(ctx.Org.Organization.AsUser())
	eff := registry.Resolve(registry.KeyLFSEnabled, s)
	if slithub_lfspolicy.LockedAbove(eff, s) {
		return false
	}
	want := ctx.FormBool("slithub_lfs_enabled")
	write, err := slithub_lfspolicy.Decide(want, eff, s)
	if err == nil && write {
		_, err = slithub_setting.Set(ctx, ctx.Doer, s, registry.KeyLFSEnabled, want)
	}
	if enforce := ctx.FormBool("slithub_lfs_enforce"); err == nil && enforce != (eff.Current != nil && eff.Current.Locked) {
		lock := slithub_setting.Unlock
		if enforce {
			lock = slithub_setting.Lock
		}
		_, err = lock(ctx, ctx.Doer, s, registry.KeyLFSEnabled)
	}
	return lfsSaveRefused(ctx, err, ctx.Org.OrgLink+"/settings")
}

// lfsSaveRefused flashes a refused rule and redirects, or answers a server error; false when err is nil.
func lfsSaveRefused(ctx *context.Context, err error, link string) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, util.ErrAlreadyExist), errors.Is(err, util.ErrPermissionDenied), errors.Is(err, util.ErrUnprocessableContent), errors.Is(err, util.ErrNotExist):
		ctx.Flash.Error(err.Error())
		ctx.Redirect(link)
	default:
		ctx.ServerError("SaveLFS", err)
	}
	return true
}
