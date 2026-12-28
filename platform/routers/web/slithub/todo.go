// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"strconv"

	stdCtx "context"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/modules/setting"
	"gitea.dev/services/context"
	slithub_todo "gitea.dev/services/slithub/todo"
)

// ManualTodo adds the issue or change request to the doer's to-do list, or completes that to-do (BR-SEARCH-04-027;
// POST /{username}/{reponame}/{issues|pulls}/{index}/todo, field action=add|done). A plain form post answered 303,
// written before the answer and not cancelled when the client leaves.
func ManualTodo(ctx *context.Context) {
	issue, err := issues_model.GetIssueByIndex(ctx, ctx.Repo.Repository.ID, ctx.PathParamInt64("index"))
	if err != nil {
		if issues_model.IsErrIssueNotExist(err) {
			ctx.NotFound(err)
		} else {
			ctx.ServerError("GetIssueByIndex", err)
		}
		return
	}
	issue.Repo = ctx.Repo.Repository
	wctx := stdCtx.WithoutCancel(ctx)
	switch ctx.FormString("action") {
	case "add":
		added, err := slithub_todo.Add(wctx, ctx.Doer, issue)
		if errors.Is(err, slithub_todo.ErrNoAccess) {
			ctx.NotFound(err)
			return
		}
		if err != nil {
			ctx.ServerError("todo.Add", err)
			return
		}
		if added {
			slithub_todo.MarkAdded(ctx.Session, issue.ID)
		}
	case "done":
		if err := slithub_todo.Done(wctx, ctx.Doer, issue); err != nil {
			ctx.ServerError("todo.Done", err)
			return
		}
	default:
		ctx.HTTPError(http.StatusBadRequest)
		return
	}
	ctx.Redirect(issue.Link(), http.StatusSeeOther)
}

// BulkTodo marks the doer's own selected to-dos done, or restores them (BR-SEARCH-04-029; POST /notifications/bulk,
// fields ids, action=done|restore, type). Answered 303 to the list; IDs of other users change nothing.
func BulkTodo(ctx *context.Context) {
	action := ctx.FormString("action")
	if action != "done" && action != "restore" {
		ctx.HTTPError(http.StatusBadRequest)
		return
	}
	raw := ctx.Req.PostForm["ids"] // repeated fields, never comma lists; one more than MaxIDs is read, the rest is not
	if len(raw) > slithub_todo.MaxIDs+1 {
		raw = raw[:slithub_todo.MaxIDs+1]
	}
	ids := make([]int64, 0, len(raw))
	for _, v := range raw {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			ctx.HTTPError(http.StatusBadRequest)
			return
		}
		ids = append(ids, id)
	}
	restore := action == "restore"
	if err := slithub_todo.Bulk(stdCtx.WithoutCancel(ctx), ctx.Doer, ids, restore); err != nil {
		ctx.ServerError("todo.Bulk", err)
		return
	}
	pageType := "unread"
	if ctx.FormString("type") == "read" {
		pageType = "read"
	}
	ctx.Redirect(setting.AppSubURL+"/notifications?type="+pageType, http.StatusSeeOther)
}
