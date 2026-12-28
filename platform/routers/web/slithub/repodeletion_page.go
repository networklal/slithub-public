// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	auth_model "gitea.dev/models/auth"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/pendingrepo"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_repodeletion "gitea.dev/services/slithub/repodeletion"
	"gitea.dev/services/slithub/repopolicy"
)

const tplPendingDeletion templates.TplName = "slithub/repo/pending_deletion"

// PendingDeletionPage renders the page of a repository pending deletion (BR-REPO-01-027, contract W18-REPO01a D10)
// and reports true; false for a repository that is not pending. Status 200 on /settings, 404 on the home.
func PendingDeletionPage(ctx *context.Context) bool {
	if ctx.Data["SlithubPendingDeletion"] == nil {
		return false
	}
	repo := ctx.Repo.Repository
	context.CheckRepoScopedToken(ctx, repo, auth_model.Read)
	if ctx.Written() {
		return true
	}
	owner, err := repopolicy.IsRepoOwner(ctx, ctx.Doer, repo)
	if err != nil {
		ctx.ServerError("IsRepoOwner", err)
		return true
	}
	d, has, err := slithub_repodeletion_model.Get(ctx, repo.ID)
	if err != nil {
		ctx.ServerError("repodeletion.Get", err)
		return true
	}
	if has {
		ctx.Data["SlithubDueAt"] = repopolicy.RFC3339(d.DueUnix)
	}
	ctx.Data["SlithubPendingOwner"] = owner
	status := http.StatusNotFound
	if pendingrepo.IsSettings(pendingrepo.RequestPath(ctx.Req), ctx.PathParam("username"), ctx.PathParam("reponame")) {
		status = http.StatusOK
	}
	ctx.HTML(status, tplPendingDeletion)
	return true
}

// RepoRestorePost restores the repository pending deletion of the request (POST /{owner}/{repo}/settings/restore).
func RepoRestorePost(ctx *context.Context) {
	if ctx.Data["SlithubPendingDeletion"] == nil {
		ctx.NotFound(nil)
		return
	}
	repo, err := slithub_repodeletion.Restore(ctx, ctx.Doer, ctx.Repo.Repository.ID)
	if err != nil {
		ctx.Flash.Error(restoreRefusal(ctx, err)) // M5
		ctx.Redirect(ctx.Repo.RepoLink + "/settings")
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.repo_deletion.restored", repo.FullName()))
	ctx.Redirect(repo.Link())
}

// restoreRefusal is the flash text of a refused restore: a fixed text per recognized outcome (not pending or unknown
// owner, retention passed, not an owner) and a generic text for anything else, so no service error text, wrapped
// lookup diagnostic, database or file error reaches the page (M5).
func restoreRefusal(ctx *context.Context, err error) string {
	switch {
	case errors.Is(err, util.ErrAlreadyExist):
		return ctx.Locale.TrString("slithub.repo_deletion.restore_expired")
	case errors.Is(err, util.ErrPermissionDenied):
		return ctx.Locale.TrString("slithub.repo_deletion.restore_not_owner")
	case errors.Is(err, util.ErrNotExist):
		return ctx.Locale.TrString("slithub.repo_deletion.restore_not_pending")
	}
	log.Error("slithub repo restore: %v", err)
	return ctx.Locale.TrString("error.occurred")
}
