// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/url"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/modules/slithub/wikipage"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	notify_service "gitea.dev/services/notify"
	slithub_wiki "gitea.dev/services/slithub/wiki"
	wiki_service "gitea.dev/services/wiki"
)

// WikiRestorePost restores a wiki page to the version of a wiki commit (BR-COLLAB-03-011).
func WikiRestorePost(ctx *context.Context) {
	page := util.IfZero(wiki_service.WebPath(wikipage.RequestWebPath(ctx.PathParamRaw("*"))), "Home")
	sha := ctx.FormString("commit")
	target, message, err := slithub_wiki.Restore(ctx, ctx.Doer, ctx.Repo.Repository, page, sha)
	// every refusal below is reached only after sha was accepted as a commit ID
	back := ctx.Repo.RepoLink + "/wiki/commit/" + url.PathEscape(sha)
	switch {
	case err == nil:
		notify_service.EditWikiPage(ctx, ctx.Doer, ctx.Repo.Repository, string(target), message)
		ctx.Flash.Success(ctx.Tr("slithub.wiki.restored"))
		ctx.Redirect(ctx.Repo.RepoLink + "/wiki/" + wiki_service.WebPathToURLPath(target))
	case errors.Is(err, slithub_wiki.ErrNotFound):
		ctx.NotFound(nil)
	case errors.Is(err, slithub_wiki.ErrRestoreNoChange):
		ctx.Flash.Error(ctx.Tr("slithub.wiki.restore_unchanged", wikipage.DisplayPath(string(page))))
		ctx.Redirect(back)
	case repo_model.IsErrWikiAlreadyExist(err):
		ctx.Flash.Error(ctx.Tr("repo.wiki.page_already_exists"))
		ctx.Redirect(back)
	case repo_model.IsErrWikiReservedName(err):
		ctx.Flash.Error(ctx.Tr("repo.wiki.reserved_page", wikipage.DisplayPath(string(page))))
		ctx.Redirect(back)
	default:
		ctx.ServerError("Restore", err)
	}
}
