// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"time"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_repodeletion "gitea.dev/services/slithub/repodeletion"
	slithub_setting "gitea.dev/services/slithub/setting"
)

const tplDeletedRepos templates.TplName = "slithub/admin/deleted_repos"

// repoPolicyFields are the organisation settings fields of contract S18 (004 rule 1, 005 rule 1).
var repoPolicyFields = []struct{ field, key, data string }{
	{"repos_visibility_change", registry.KeyReposVisibilityChange, "SlithubReposVisibilityChange"},
	{"repos_delete_transfer", registry.KeyReposDeleteTransfer, "SlithubReposDeleteTransfer"},
}

// RepoPolicySettingsData sets the two repository policies of the organisation settings page and whether each is
// locked above the organisation.
func RepoPolicySettingsData(ctx *context.Context) {
	s := slithub_setting.ScopeOfOrg(ctx.Org.Organization.AsUser())
	for _, f := range repoPolicyFields {
		ctx.Data[f.data] = registry.String(f.key, s)
		ctx.Data[f.data+"Locked"] = lockedAbove(registry.Resolve(f.key, s), s) // slithub: BR-REPO-01-009
	}
	eff := registry.Resolve(registry.KeyReposBuiltinTemplates, s)                                  // slithub: BR-REPO-01-009
	ctx.Data["SlithubReposBuiltinTemplates"] = registry.Bool(registry.KeyReposBuiltinTemplates, s) // slithub: BR-REPO-01-009
	ctx.Data["SlithubReposBuiltinTemplatesEnforce"] = eff.Current != nil && eff.Current.Locked     // slithub: BR-REPO-01-009
	ctx.Data["SlithubReposBuiltinTemplatesLocked"] = lockedAbove(eff, s)                           // slithub: BR-REPO-01-009
}

// lockedAbove reports a lock at the instance or at an ancestor group, not at this organisation. // slithub: BR-REPO-01-009
func lockedAbove(eff registry.Effective, s registry.Scope) bool { // slithub: BR-REPO-01-009
	return eff.LockedAt != "" && (eff.LockedAt != registry.ScopeOrg || eff.Row.ScopeID != s.ID) // slithub: BR-REPO-01-009
}

// saveBuiltinTemplates stores a changed switch and its enforce box; an unchecked box means off only when the fields // slithub: BR-REPO-01-009
// were on the form.
func saveBuiltinTemplates(ctx *context.Context, s registry.Scope) error { // slithub: BR-REPO-01-009
	eff := registry.Resolve(registry.KeyReposBuiltinTemplates, s) // slithub: BR-REPO-01-009
	if ctx.FormString("repos_builtin_templates_form") == "" || lockedAbove(eff, s) {
		return nil
	}
	if on := ctx.FormBool("repos_builtin_templates"); on != registry.Bool(registry.KeyReposBuiltinTemplates, s) {
		if _, err := slithub_setting.Set(ctx, ctx.Doer, s, registry.KeyReposBuiltinTemplates, on); err != nil {
			return err
		}
	}
	enforce := ctx.FormBool("repos_builtin_templates_enforce")
	if enforce == (eff.Current != nil && eff.Current.Locked) {
		return nil
	}
	lock := slithub_setting.Unlock
	if enforce {
		lock = slithub_setting.Lock
	}
	_, err := lock(ctx, ctx.Doer, s, registry.KeyReposBuiltinTemplates)
	return err
}

// SaveRepoPolicy stores a changed repository policy at organisation scope; on a refusal it flashes the rule,
// redirects and returns true; on success it returns false so upstream saves.
func SaveRepoPolicy(ctx *context.Context) bool {
	s := slithub_setting.ScopeOfOrg(ctx.Org.Organization.AsUser())
	for _, f := range repoPolicyFields {
		v := ctx.FormString(f.field)
		if v == "" || registry.String(f.key, s) == v {
			continue
		}
		if _, err := slithub_setting.Set(ctx, ctx.Doer, s, f.key, v); err != nil {
			return repoPolicySaveRefused(ctx, err) // slithub: BR-REPO-01-009
		}
	}
	if err := saveBuiltinTemplates(ctx, s); err != nil { // slithub: BR-REPO-01-009
		return repoPolicySaveRefused(ctx, err) // slithub: BR-REPO-01-009
	} // slithub: BR-REPO-01-009
	return false
}

// repoPolicySaveRefused flashes the rule of a refused save or answers a server error. // slithub: BR-REPO-01-009
func repoPolicySaveRefused(ctx *context.Context, err error) bool { // slithub: BR-REPO-01-009
	if !errors.Is(err, util.ErrAlreadyExist) && !errors.Is(err, util.ErrPermissionDenied) &&
		!errors.Is(err, util.ErrUnprocessableContent) && !errors.Is(err, util.ErrNotExist) &&
		!errors.Is(err, util.ErrInvalidArgument) {
		ctx.ServerError("SaveRepoPolicy", err)
		return true
	}
	ctx.Flash.Error(err.Error())
	ctx.Redirect(ctx.Org.OrgLink + "/settings")
	return true
}

// RepoPolicyRefused answers a policy refusal of a repository delete or transfer as a JSON error (H9).
func RepoPolicyRefused(ctx *context.Context, err error) bool {
	if repo_model.IsErrRepoAlreadyExist(err) || repo_model.IsErrRepoTransferInProgress(err) {
		return false // upstream answers these with its localized texts
	}
	if errors.Is(err, util.ErrPermissionDenied) || errors.Is(err, util.ErrNotExist) || errors.Is(err, util.ErrAlreadyExist) {
		ctx.JSONError(err.Error())
		return true
	}
	return false
}

// deletedRepoRow is one row of the administrator's deleted repositories page.
type deletedRepoRow struct {
	RepoID    int64
	FullName  string
	DeletedBy string
	DeletedAt time.Time
	DueAt     time.Time
}

// AdminDeletedRepos renders /-/admin/repos?deleted=1 (005 #3, #5); false without deleted=1.
func AdminDeletedRepos(ctx *context.Context) bool {
	if !ctx.FormBool("deleted") {
		return false
	}
	ctx.Data["Title"] = ctx.Tr("slithub.repos.deleted_list")
	ctx.Data["PageIsAdminRepositories"] = true
	page := max(ctx.FormInt("page"), 1)
	pageSize := setting.UI.Admin.RepoPagingNum
	keyword := ctx.FormTrim("q")
	list, total, err := slithub_repodeletion.ListAll(ctx, ctx.Doer, keyword, db.ListOptions{Page: page, PageSize: pageSize})
	if err != nil {
		ctx.ServerError("ListAll", err)
		return true
	}
	rows := make([]deletedRepoRow, 0, len(list))
	for _, d := range list {
		r, err := slithub_repodeletion.ToAPI(ctx, d)
		if err != nil {
			ctx.ServerError("ToAPI", err)
			return true
		}
		by := user_model.NewGhostUser().Name
		if u, err := user_model.GetUserByID(ctx, d.DeletedBy); err == nil {
			by = u.Name
		}
		rows = append(rows, deletedRepoRow{RepoID: r.RepoID, FullName: r.FullName, DeletedBy: by, DeletedAt: r.DeletedAt, DueAt: r.DueAt})
	}
	ctx.Data["SlithubDeletedRepos"] = rows
	ctx.Data["Keyword"] = keyword
	ctx.Data["Page"] = context.NewPagerBuilder(ctx).TotalCount(total).PerPageLimit(pageSize).CurPage(page).Build()
	ctx.HTML(http.StatusOK, tplDeletedRepos)
	return true
}

const deletedReposLink = "/-/admin/repos?deleted=1"

// RestoreRepoPost restores a repository pending deletion from the administrator page (005 #3).
func RestoreRepoPost(ctx *context.Context) {
	repo, err := slithub_repodeletion.Restore(ctx, ctx.Doer, ctx.FormInt64("repo_id"))
	if !flashRepoDeletionError(ctx, err) {
		ctx.Flash.Success(ctx.Locale.TrString("slithub.repos.restored", repo.FullName()))
	}
	ctx.Redirect(setting.AppSubURL + deletedReposLink)
}

// PurgeRepoPost deletes a repository pending deletion permanently from the administrator page (005 #5).
func PurgeRepoPost(ctx *context.Context) {
	id := ctx.FormInt64("repo_id")
	name := ""
	if r, err := slithub_repodeletion.ToAPI(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: id}); err == nil {
		name = r.FullName
	}
	if err := slithub_repodeletion.PermanentDelete(ctx, ctx.Doer, id); !flashRepoDeletionError(ctx, err) {
		ctx.Flash.Success(ctx.Locale.TrString("slithub.repos.purged", name))
	}
	ctx.Redirect(setting.AppSubURL + deletedReposLink)
}

// flashRepoDeletionError flashes the rule text of a refusal; false when err is nil.
func flashRepoDeletionError(ctx *context.Context, err error) bool {
	if err == nil {
		return false
	}
	ctx.Flash.Error(err.Error())
	return true
}
