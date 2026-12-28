// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-CR-04-013

import (
	"errors"
	"html/template"
	"net/http"

	issues_model "gitea.dev/models/issues"
	mergerule_model "gitea.dev/models/slithub/mergerule"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/svg"
	"gitea.dev/services/context"
	"gitea.dev/services/forms"
	pull_service "gitea.dev/services/pull"
	slithub_approval "gitea.dev/services/slithub/approval"
	slithub_mergerule "gitea.dev/services/slithub/mergerule"
)

// slithubRevokeReview answers the "revoke" type of the review submit form (contract W18-CR04a D10): the doer's own
// approval is withdrawn, the box's text kept as a Comment review. It decides nothing.
func slithubRevokeReview(ctx *context.Context, issue *issues_model.Issue, form *forms.SubmitReviewForm) {
	var attachments []string
	if setting.Attachment.Enabled {
		attachments = form.Files
	}
	err := slithub_approval.RevokeWithReview(ctx, ctx.Doer, ctx.Repo.GitRepo, issue, form.Content, form.CommitID, attachments)
	switch {
	case err == nil:
		ctx.JSONRedirect(issue.Link())
	case errors.Is(err, slithub_approval.ErrNoApproval):
		ctx.JSONError(ctx.Tr("slithub.approval.no_approval"))
	case pull_service.IsErrDismissRequestOnClosedPR(err):
		ctx.Status(http.StatusForbidden)
	default:
		ctx.ServerError("RevokeWithReview", err)
	}
}

// slithubApprovalRules adds the applicable approval rules to the merge box (contract W18-CR04b D8, BR-CR-04-008).
// Unmet rules block like the approval count; met rules are an information item.
func (prInfo *pullRequestViewInfo) slithubApprovalRules(ctx *context.Context) {
	pull := prInfo.issue.PullRequest
	if pull.HasMerged || prInfo.issue.IsClosed {
		return
	}
	v, err := slithub_mergerule.MergeBoxRules(ctx, prInfo.ProtectedBranchRule, pull, ctx.Locale)
	if err != nil {
		ctx.ServerError("MergeBoxRules", err)
		return
	}
	if v == nil {
		return
	}
	data := prInfo.MergeBoxData
	if v.Met {
		data.infoMergePrompts.AddInfoItem(svg.RenderHTML("octicon-check"), ctx.Locale.Tr("slithub.approval_rule.met"), escapeStringSliceToHTML(v.Lines))
	} else {
		data.isBlockedByApprovals = true
		data.infoProtectionBlockers.AddErrorItem(ctx.Locale.Tr("slithub.approval_rule.unmet"), escapeStringSliceToHTML(v.Lines))
	}
	if len(v.ChangesRequested) > 0 && !data.isBlockedByRejection { // else the base list stands
		data.isBlockedByRejection = true
		data.infoProtectionBlockers.AddErrorItem(ctx.Locale.Tr("repo.pulls.blocked_by_rejection"), escapeStringSliceToHTML(v.ChangesRequested))
	}
}

// slithubThreads shows the open-thread counter and takes merge-now away while the threads block, for every user
// (contract W18-CR04b D9, BR-CR-04-022).
func (prInfo *pullRequestViewInfo) slithubThreads(ctx *context.Context) {
	pull := prInfo.issue.PullRequest
	if pull.HasMerged || prInfo.issue.IsClosed {
		return
	}
	n, block, err := mergerule_model.ThreadsBlock(ctx, pull)
	if err != nil {
		ctx.ServerError("ThreadsBlock", err)
		return
	}
	if n == 0 {
		return
	}
	key := "slithub.threads.open"
	if block {
		key = "slithub.threads.block"
	}
	var text template.HTML
	if n == 1 {
		text = ctx.Locale.Tr(key + "_one")
	} else {
		text = ctx.Locale.Tr(key+"_many", n)
	}
	data := prInfo.MergeBoxData
	if block {
		data.canMergeNow = false
		data.infoProtectionBlockers.AddErrorItem(text)
	} else {
		data.infoMergePrompts.AddInfoItem(svg.RenderHTML("octicon-comment-discussion"), text)
	}
}
