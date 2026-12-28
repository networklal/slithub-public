// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-CR-01-007

import (
	"gitea.dev/modules/log"
	"gitea.dev/services/context"
	git_service "gitea.dev/services/git"
	slithub_prtemplate "gitea.dev/services/slithub/prtemplate"
)

// slithubPRTemplates lists the folder templates of the default branch; an error leaves the page as without them.
func slithubPRTemplates(ctx *context.Context) []slithub_prtemplate.Entry {
	commit, err := ctx.Repo.GitRepo.GetBranchCommit(ctx, ctx.Repo.Repository.DefaultBranch)
	if err != nil {
		return nil
	}
	list, err := slithub_prtemplate.List(ctx, ctx.Repo.GitRepo, commit)
	if err != nil {
		log.Error("prtemplate.List [repo_id: %d]: %v", ctx.Repo.Repository.ID, err)
	}
	return list
}

// slithubFillPRTemplate substitutes the variables of an applied Markdown template, before the text of any commit
// is added to it, and sets what the chooser needs. Form templates are not substituted.
func slithubFillPRTemplate(ctx *context.Context, ci *git_service.CompareInfo, list []slithub_prtemplate.Entry) {
	if ctx.Doer == nil {
		return // only a signed-in visitor gets the form
	}
	query := ctx.Req.URL.Query()
	query.Set("expand", "1")
	ctx.Data["SlithubPRTemplates"] = list
	ctx.Data["SlithubPRTemplateLink"] = ctx.Link + "?" + query.Encode()

	text, ok := ctx.Data[pullRequestTemplateKey].(string)
	if !ok || ctx.Data["Fields"] != nil {
		return
	}
	ctx.Data["SlithubPRTemplateApplied"] = true
	title, _ := ctx.Data["title"].(string)
	vars, err := slithub_prtemplate.Vars(ctx, ctx.Doer, ci.HeadRef.ShortName(), ci.BaseRef.ShortName(), ci.Commits, title)
	if err != nil {
		log.Error("prtemplate.Vars [repo_id: %d]: %v", ctx.Repo.Repository.ID, err)
		return
	}
	ctx.Data[pullRequestTemplateKey] = slithub_prtemplate.Substitute(text, vars)
}
