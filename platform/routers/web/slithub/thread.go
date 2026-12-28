// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub // slithub: BR-COLLAB-02-001

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	issues_model "gitea.dev/models/issues"
	conversation_model "gitea.dev/models/slithub/conversation"
	user_model "gitea.dev/models/user"
	slithub_limit "gitea.dev/modules/slithub/limit"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	issue_service "gitea.dev/services/issue"
	slithub_conversation "gitea.dev/services/slithub/conversation"
	slithub_mergerule "gitea.dev/services/slithub/mergerule"
)

// threadComment loads the plain comment of the route with its issue. A comment of another repository, of a unit
// the doer cannot read, or of another type is 404 (SEC-10).
func threadComment(ctx *context.Context, id int64) *issues_model.Comment {
	comment, err := issues_model.GetCommentByID(ctx, id)
	if err == nil {
		err = comment.LoadIssue(ctx)
	}
	if err != nil {
		ctx.NotFoundOrServerError("GetCommentByID", func(err error) bool { return errors.Is(err, util.ErrNotExist) }, err)
		return nil
	}
	issue := comment.Issue
	if issue.RepoID != ctx.Repo.Repository.ID || !ctx.Repo.Permission.CanReadIssuesOrPulls(issue.IsPull) ||
		comment.Type != issues_model.CommentTypeComment {
		ctx.NotFound(nil)
		return nil
	}
	issue.Repo = ctx.Repo.Repository
	return comment
}

func refuseReply(ctx *context.Context, status int, message string) {
	ctx.JSON(status, map[string]any{"errorMessage": message})
}

// threadError answers a refusal with its status and text, else a server error.
func threadError(ctx *context.Context, logMessage string, err error) {
	if status, message, ok := slithub_limit.Prepare(ctx.Resp.Header(), err); ok {
		refuseReply(ctx, status, message)
		return
	}
	ctx.ServerError(logMessage, err)
}

func redirectToComment(ctx *context.Context, issue *issues_model.Issue, id int64) {
	ctx.JSONRedirect(fmt.Sprintf("%s#issuecomment-%d", issue.Link(), id))
}

// ReplyToComment posts a reply in the thread of a comment.
func ReplyToComment(ctx *context.Context) {
	comment := threadComment(ctx, ctx.PathParamInt64("id"))
	if comment == nil {
		return
	}
	rootID, err := conversation_model.RootOf(ctx, comment.ID)
	if err != nil {
		ctx.ServerError("RootOf", err)
		return
	}
	// an orphan reply finds no root: 404
	root := comment
	if rootID != comment.ID {
		if root = threadComment(ctx, rootID); root == nil {
			return
		}
	}
	issue := root.Issue
	content := ctx.FormString("slithub_reply")
	if strings.TrimSpace(content) == "" {
		refuseReply(ctx, http.StatusBadRequest, ctx.Locale.TrString("slithub.conversation.empty_reply"))
		return
	}
	if issue_service.IsLockedForDoer(issue, ctx.Repo.Permission) {
		refuseReply(ctx, http.StatusForbidden, ctx.Locale.TrString("repo.issues.comment_on_locked"))
		return
	}
	if err := slithub_conversation.CheckReplyWindow(root); err != nil {
		threadError(ctx, "CheckReplyWindow", err)
		return
	}
	reply, err := issue_service.CreateIssueComment(ctx, ctx.Doer, ctx.Repo.Repository, issue, content, nil)
	if errors.Is(err, user_model.ErrBlockedUser) {
		refuseReply(ctx, http.StatusForbidden, ctx.Locale.TrString("repo.issues.comment.blocked_user"))
		return
	} else if err != nil {
		threadError(ctx, "CreateIssueComment", err)
		return
	}
	// on an error the reply stays a top-level comment: nothing is lost
	if err := conversation_model.RecordReply(ctx, root, reply); err != nil {
		ctx.ServerError("RecordReply", err)
		return
	}
	redirectToComment(ctx, issue, reply.ID)
}

// ChangeThread resolves or reopens the thread of a root comment.
func ChangeThread(ctx *context.Context) {
	root := threadComment(ctx, ctx.PathParamInt64("id"))
	if root == nil {
		return
	}
	rootID, err := conversation_model.RootOf(ctx, root.ID)
	if err != nil {
		ctx.ServerError("RootOf", err)
		return
	}
	if rootID != root.ID {
		ctx.NotFound(nil)
		return
	}
	issue := root.Issue
	may, err := slithub_mergerule.MayResolveTimeline(ctx, ctx.Repo.Permission, issue, ctx.Doer)
	if err != nil {
		ctx.ServerError("mayResolve", err)
		return
	}
	resolve := ctx.PathParam("action") == "resolve"
	if err := slithub_conversation.ResolveThread(ctx, ctx.Doer, root, may, resolve); err != nil {
		threadError(ctx, "ResolveThread", err)
		return
	}
	if resolve && issue.IsPull {
		slithub_mergerule.AfterResolve(ctx, root) // a scheduled merge rechecks; errors are logged there
	}
	redirectToComment(ctx, issue, root.ID)
}
