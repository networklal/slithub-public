// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-COLLAB-02-001

import (
	issues_model "gitea.dev/models/issues"
	conversation_model "gitea.dev/models/slithub/conversation"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/services/context"
	issue_service "gitea.dev/services/issue"
	slithub_conversation "gitea.dev/services/slithub/conversation"
	slithub_mergerule "gitea.dev/services/slithub/mergerule"
)

// slithubTimeline applies the doer's activity view to the timeline and moves thread replies below their root.
func slithubTimeline(ctx *context.Context, issue *issues_model.Issue) {
	filter, sort := slithub_conversation.FilterAll, slithub_conversation.SortOldest
	if ctx.IsSigned {
		var err error
		if filter, sort, err = slithub_conversation.ActivityView(ctx, ctx.Doer.ID); err != nil {
			ctx.ServerError("ActivityView", err)
			return
		}
	}
	ctx.Data["SlithubActivity"] = map[string]string{"Filter": filter, "Sort": sort}
	if shows, ok := ctx.Data["ShouldShowCommentType"].(func(issues_model.CommentType) bool); ok {
		ctx.Data["ShouldShowCommentType"] = func(t issues_model.CommentType) bool {
			return shows(t) && slithub_conversation.Shows(filter, t)
		}
	}

	threads, err := conversation_model.ListByIssue(ctx, issue.ID)
	if err != nil {
		ctx.ServerError("ListByIssue", err)
		return
	}
	top, replies := slithub_conversation.Arrange(issue.Comments, threads, sort)
	issue.Comments = top

	member := map[int64]bool{}
	byRoot := map[int64]*conversation_model.Thread{}
	for _, t := range threads {
		byRoot[t.RootID] = t
		for _, id := range t.ReplyIDs {
			member[id] = true
		}
	}
	mayResolve := false
	if ctx.IsSigned {
		// a failed check hides the button; the route decides again
		if mayResolve, err = slithub_mergerule.MayResolveTimeline(ctx, ctx.Repo.Permission, issue, ctx.Doer); err != nil {
			log.Error("MayResolveTimeline: %v", err)
			mayResolve = false
		}
	}
	writable := ctx.IsSigned && !ctx.Repo.Repository.IsArchived
	resolverIDs := make([]int64, 0, len(threads))
	for _, t := range threads {
		if t.ResolvedUnix > 0 {
			resolverIDs = append(resolverIDs, t.ResolvedBy)
		}
	}
	users, err := user_model.GetPossibleUserByIDs(ctx, resolverIDs)
	if err != nil {
		ctx.ServerError("GetPossibleUserByIDs", err)
		return
	}
	resolvers := map[int64]*user_model.User{}
	for _, u := range users {
		resolvers[u.ID] = u
	}
	views := map[int64]*slithub_conversation.ThreadView{}
	for _, c := range top {
		if c.Type != issues_model.CommentTypeComment || member[c.ID] {
			continue
		}
		view := &slithub_conversation.ThreadView{
			Replies:  replies[c.ID],
			CanReply: writable && !issue_service.IsLockedForDoer(issue, ctx.Repo.Permission) && slithub_conversation.CheckReplyWindow(c) == nil,
		}
		if t := byRoot[c.ID]; t != nil && len(view.Replies) > 0 {
			view.CanResolve = writable && slithub_conversation.CanResolveThread(ctx.Doer, c, mayResolve)
			if view.Resolved = t.ResolvedUnix > 0; view.Resolved {
				if view.Resolver = resolvers[t.ResolvedBy]; view.Resolver == nil {
					view.Resolver = user_model.NewGhostUser()
				}
			}
		}
		views[c.ID] = view
	}
	ctx.Data["SlithubThreads"] = views
}
