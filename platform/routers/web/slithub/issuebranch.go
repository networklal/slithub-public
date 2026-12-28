// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/limit"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	release_service "gitea.dev/services/release"
	slithub_issuebranch "gitea.dev/services/slithub/issuebranch"
	slithub_refname "gitea.dev/services/slithub/refname"
)

const tplIssueBranch templates.TplName = "slithub/repo/issue_branch"

// issueForBranch loads the issue of the path for a user who may start the flow; anything else is 404.
func issueForBranch(ctx *context.Context) *issues_model.Issue {
	issue, err := issues_model.GetIssueByIndex(ctx, ctx.Repo.Repository.ID, ctx.PathParamInt64("index"))
	if err != nil {
		ctx.NotFoundOrServerError("GetIssueByIndex", issues_model.IsErrIssueNotExist, err)
		return nil
	}
	if issue.IsPull || !slithub_issuebranch.CanStart(ctx, ctx.Doer, ctx.Repo.Repository) {
		ctx.NotFound(nil)
		return nil
	}
	issue.Repo = ctx.Repo.Repository
	return issue
}

// IssueBranchForm shows the form that creates a branch and a change request from an issue (BR-CR-01-003).
func IssueBranchForm(ctx *context.Context) {
	issue := issueForBranch(ctx)
	if issue == nil {
		return
	}
	ctx.Data["Title"] = ctx.Tr("slithub.issue_branch.title")
	ctx.Data["PageIsIssueList"] = true
	ctx.Data["Issue"] = issue
	ctx.Data["BranchName"] = slithub_issuebranch.BranchName(issue.Index, issue.Title)
	ctx.Data["DefaultBranch"] = util.IfZero(ctx.Repo.Repository.DefaultBranch, setting.Repository.DefaultBranch)
	ctx.HTML(http.StatusOK, tplIssueBranch)
}

// IssueBranchCreate creates them and opens the new change request.
func IssueBranchCreate(ctx *context.Context) {
	issue := issueForBranch(ctx)
	if issue == nil {
		return
	}
	name := ctx.FormTrim("branch_name")
	pr, err := slithub_issuebranch.Create(ctx, ctx.Doer, ctx.Repo.Repository, issue, name, ctx.FormString("close_issue") == "on")
	if err == nil {
		ctx.Redirect(pr.Issue.Link())
		return
	}

	var rejected *git.ErrPushRejected
	var tagExists release_service.ErrTagAlreadyExists
	var conflict git_model.ErrBranchNameConflict
	refusal, limited := limit.AsRefusal(err)
	switch {
	case errors.As(err, &rejected):
		ctx.Flash.Error(ctx.Tr("slithub.issue_branch.push_refused", rejected.Message))
	case git_model.IsErrBranchAlreadyExists(err) || git.IsErrPushOutOfDate(err):
		ctx.Flash.Error(ctx.Tr("repo.branch.branch_already_exists", name))
	case errors.As(err, &conflict):
		ctx.Flash.Error(ctx.Tr("repo.branch.branch_name_conflict", name, conflict.BranchName))
	case errors.As(err, &tagExists):
		ctx.Flash.Error(ctx.Tr("repo.branch.tag_collision", tagExists.TagName))
	case errors.Is(err, slithub_issuebranch.ErrInvalidBranchName):
		ctx.Flash.Error(ctx.Tr("slithub.issue_branch.invalid_name"))
	case slithub_refname.IsErrNameRule(err):
		ctx.Flash.Error(err.Error())
	case limited:
		ctx.Flash.Error(refusal.Error())
	case errors.Is(err, user_model.ErrBlockedUser):
		ctx.Flash.Error(ctx.Tr("repo.pulls.new.blocked_user"))
	default:
		ctx.ServerError("slithub issuebranch Create", err)
		return
	}
	ctx.Redirect(issue.Link() + "/change_request")
}
