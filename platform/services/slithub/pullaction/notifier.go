// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package pullaction holds the actions a change request offers after an event or on its page: the start of an
// auto-merge check when a draft becomes ready, the /rebase comment command and the revert action
// (contract W18-CR05b).
package pullaction

import (
	"context"

	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	"gitea.dev/services/automergequeue"
	notify_service "gitea.dev/services/notify"
	pull_service "gitea.dev/services/pull"
)

func init() {
	notify_service.RegisterNotifier(new(notifier))
}

type notifier struct {
	notify_service.NullNotifier
}

// IssueChangeTitle queues an auto-merge check when a draft becomes ready (BR-CR-05-014). The check itself applies
// the schedule and every merge requirement.
func (*notifier) IssueChangeTitle(ctx context.Context, _ *user_model.User, issue *issues_model.Issue, oldTitle string) {
	if !issue.IsPull || !issues_model.HasWorkInProgressPrefix(oldTitle) || issues_model.HasWorkInProgressPrefix(issue.Title) {
		return
	}
	if err := issue.LoadPullRequest(ctx); err != nil {
		log.Error("auto-merge: load change request of issue %d: %v", issue.ID, err)
		return
	}
	automergequeue.StartAutoMergeCheckByPullHead(ctx, issue.PullRequest)
}

// IssueChangeStatus brings the head ref of a reopened change request to its branch and records the pushed commits
// (BR-CR-04-020). On error the merge stays refused by pull_service.MergeHead.
func (*notifier) IssueChangeStatus(ctx context.Context, doer *user_model.User, _ string, issue *issues_model.Issue, _ *issues_model.Comment, isClosed bool) {
	if isClosed || !issue.IsPull {
		return
	}
	if err := reopened(ctx, doer, issue); err != nil {
		log.Error("reopen: head of change request of issue %d: %v", issue.ID, err)
	}
}

func reopened(ctx context.Context, doer *user_model.User, issue *issues_model.Issue) error {
	if err := issue.LoadPullRequest(ctx); err != nil {
		return err
	}
	pr := issue.PullRequest
	pr.Issue = issue
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return err
	}
	old, err := git.GetFullCommitID(ctx, pr.BaseRepo, pr.GetGitHeadRefName())
	if err != nil {
		old = "" // SyncHead counts it as moved; there is no range to record
	}
	moved, err := pull_service.SyncHead(ctx, doer, pr)
	if err != nil || !moved || old == "" {
		return err
	}
	head, err := git.GetFullCommitID(ctx, pr.BaseRepo, pr.GetGitHeadRefName())
	if err != nil {
		return err
	}
	_, _, err = pull_service.CreatePushPullComment(ctx, doer, pr, old, head, false)
	return err
}

// CreateIssueComment runs the /rebase command of a new comment (BR-CR-05-028).
func (*notifier) CreateIssueComment(ctx context.Context, doer *user_model.User, _ *repo_model.Repository,
	issue *issues_model.Issue, comment *issues_model.Comment, _ []*user_model.User,
) {
	runRebaseCommand(ctx, doer, issue, comment)
}
