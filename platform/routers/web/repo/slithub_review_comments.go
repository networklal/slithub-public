// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-CR-03-001

import (
	"context"
	"net/http"
	"slices"
	"strconv"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	slithub_limit "gitea.dev/modules/slithub/limit" // slithub: BR-COLLAB-02-001
	gitea_context "gitea.dev/services/context"
	"gitea.dev/services/forms"
	"gitea.dev/services/gitdiff"
	slithub_conversation "gitea.dev/services/slithub/conversation" // slithub: BR-COLLAB-02-001
	slithub_mergerule "gitea.dev/services/slithub/mergerule"       // slithub: BR-CR-04-022
	slithub_reviewcomment "gitea.dev/services/slithub/reviewcomment"
	slithub_suggestion "gitea.dev/services/slithub/suggestion"
)

// slithubBeforeCodeComment checks the range and the resolve option before anything is written (W18-CR03a D4, D9).
func slithubBeforeCodeComment(ctx *gitea_context.Context, form *forms.CodeCommentForm, issue *issues_model.Issue, signedLine int64) (context.Context, bool) { // slithub: BR-COLLAB-02-001
	var start int64
	var err error
	if s := ctx.FormString("slithub_line_start"); s != "" {
		if start, err = strconv.ParseInt(s, 10, 64); err != nil {
			err = slithub_reviewcomment.ErrRangeInvalid
		}
	}
	if err == nil {
		start, err = slithub_reviewcomment.ParseRange(signedLine, start, form.Reply != 0)
	}
	switch e := err.(type) {
	case nil:
	case slithub_reviewcomment.ErrRangeTooLong:
		ctx.JSONError(ctx.Tr("slithub.review.range_too_long", e.Max))
		return nil, false
	default:
		ctx.JSONError(ctx.Tr("slithub.review.range_invalid"))
		return nil, false
	}

	if action := ctx.FormString("slithub_resolve"); action == "resolve" || action == "reopen" {
		if form.Reply == 0 {
			ctx.JSONError(ctx.Tr("slithub.review.resolve_needs_reply"))
			return nil, false
		}
		issue := GetActionIssue(ctx)
		if ctx.Written() {
			return nil, false
		}
		allowed, err := slithub_mergerule.CanResolve(ctx, issue, ctx.Doer) // slithub: BR-CR-04-022
		if err != nil {
			ctx.ServerError("CanMarkConversation", err)
			return nil, false
		}
		if !allowed {
			ctx.JSON(http.StatusForbidden, map[string]any{"errorMessage": ctx.Tr("slithub.review.resolve_refused")})
			return nil, false
		}
	}
	// slithub: BR-COLLAB-02-001: the service check backs this up; here the form gets the JSON refusal
	if err := slithub_conversation.CheckCodeReply(ctx, issue.ID, ctx.Doer.ID, form.TreePath, signedLine, !form.SingleReview, form.Reply); err != nil { // slithub: BR-COLLAB-02-001
		if refusal, ok := slithub_limit.AsRefusal(err); ok { // slithub: BR-COLLAB-02-001
			ctx.JSON(refusal.RefusalStatus(), map[string]any{"errorMessage": refusal.Error()}) // slithub: BR-COLLAB-02-001
		} else { // slithub: BR-COLLAB-02-001
			ctx.ServerError("CheckCodeReply", err) // slithub: BR-COLLAB-02-001
		} // slithub: BR-COLLAB-02-001
		return nil, false // slithub: BR-COLLAB-02-001
	} // slithub: BR-COLLAB-02-001
	if start == 0 {
		return ctx, true
	}
	return slithub_reviewcomment.WithStart(ctx, start), true
}

// slithubAfterCodeComment resolves or reopens the thread of a reply that asked for it (D9, A-414 item 8). The
// permission was checked before the reply was written.
func slithubAfterCodeComment(ctx *gitea_context.Context, reply *issues_model.Comment, form *forms.CodeCommentForm) bool {
	action := ctx.FormString("slithub_resolve")
	if form.Reply == 0 || (action != "resolve" && action != "reopen") {
		return true
	}
	root := new(issues_model.Comment)
	// explicit conditions: FindCommentsOptions skips line 0
	has, err := db.GetEngine(ctx).
		Where("issue_id = ? AND review_id = ? AND type = ? AND tree_path = ? AND line = ? AND id <> ?",
			reply.IssueID, form.Reply, issues_model.CommentTypeCode, reply.TreePath, reply.Line, reply.ID).
		OrderBy("created_unix ASC, id ASC").Get(root)
	if err != nil {
		ctx.ServerError("find the thread root", err)
		return false
	}
	if !has {
		return true
	}
	if err := issues_model.MarkConversation(ctx, root, ctx.Doer, action == "resolve"); err != nil {
		ctx.ServerError("MarkConversation", err)
		return false
	}
	if action == "resolve" { // slithub: BR-CR-04-022
		slithub_mergerule.AfterResolve(ctx, root) // slithub: BR-CR-04-022
	} // slithub: BR-CR-04-022
	return true
}

// slithubFileThread keeps the file comments only: line 0 fetches every line of the path (D5).
func slithubFileThread(comment *issues_model.Comment, comments issues_model.CommentList) issues_model.CommentList {
	if comment.Line != 0 {
		return comments
	}
	return slices.DeleteFunc(comments, func(c *issues_model.Comment) bool { return c.Line != 0 })
}

// slithubDiffSuggestions are the suggestions among the line comments of the files page (D10).
func slithubDiffSuggestions(ctx *gitea_context.Context, issue *issues_model.Issue, diff *gitdiff.Diff) map[int64]*slithub_suggestion.View {
	var comments []*issues_model.Comment
	for _, file := range diff.Files {
		for _, section := range file.Sections {
			for _, line := range section.Lines {
				comments = append(comments, line.Comments...)
			}
		}
	}
	return slithub_suggestion.Views(ctx, ctx.Doer, issue, comments)
}

// slithubExcerptSuggestions are the suggestions among the comments of expanded lines.
func slithubExcerptSuggestions(ctx *gitea_context.Context, issue *issues_model.Issue, lineComments map[int64][]*issues_model.Comment) map[int64]*slithub_suggestion.View {
	var comments []*issues_model.Comment
	for _, list := range lineComments {
		comments = append(comments, list...)
	}
	return slithub_suggestion.Views(ctx, ctx.Doer, issue, comments)
}
