// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergequeue

import (
	"context"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	mergequeue_model "gitea.dev/models/slithub/mergequeue"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	"gitea.dev/modules/repository"
	notify_service "gitea.dev/services/notify"
)

// The callbacks run while Process may hold the queue lock (the queue's own merge notifies synchronously), so none
// takes it: each pushes the branch key to the queue (D6, lock rule).
type notifier struct {
	notify_service.NullNotifier
}

func init() {
	notify_service.RegisterNotifier(new(notifier))
}

// pushEntry schedules the queue that holds the request.
func pushEntry(ctx context.Context, pullID int64) {
	e, err := mergequeue_model.LiveEntryByPull(ctx, pullID)
	if err != nil {
		log.Error("merge queue: entry of pull %d: %v", pullID, err)
	} else if e != nil {
		pushQueue(branchKey(e.RepoID, e.BaseBranch))
	}
}

func pushCommit(ctx context.Context, repoID int64, sha string) {
	e, err := mergequeue_model.LiveEntryByQueueCommit(ctx, repoID, sha)
	if err != nil {
		log.Error("merge queue: entry of commit %s: %v", sha, err)
	} else if e != nil {
		pushQueue(branchKey(e.RepoID, e.BaseBranch))
	}
}

func queueEnabled(ctx context.Context, repoID int64, ref git.RefName) bool {
	if !ref.IsBranch() {
		return false
	}
	on, err := mergequeue_model.IsQueueBranchEnabled(ctx, repoID, ref.BranchName())
	if err != nil {
		log.Error("merge queue: %v", err)
	}
	return on
}

func (*notifier) CreateCommitStatus(ctx context.Context, repo *repo_model.Repository, _ *repository.PushCommit, _ *user_model.User, status *git_model.CommitStatus) {
	pushCommit(ctx, repo.ID, status.SHA)
}

func (*notifier) WorkflowRunStatusUpdate(ctx context.Context, repo *repo_model.Repository, _ *user_model.User, run *actions_model.ActionRun) {
	pushCommit(ctx, repo.ID, run.CommitSHA)
}

func (*notifier) MergePullRequest(ctx context.Context, doer *user_model.User, pr *issues_model.PullRequest) {
	skipped(ctx, doer, pr)
}

func (*notifier) AutoMergePullRequest(ctx context.Context, doer *user_model.User, pr *issues_model.PullRequest) {
	skipped(ctx, doer, pr)
}

// skipped records a merge outside the queue (D8): the entry ends, and every other one is rebuilt on the new target.
// An entry in merging is the queue's own merge and is left to Process.
func skipped(ctx context.Context, doer *user_model.User, pr *issues_model.PullRequest) {
	e, err := mergequeue_model.LiveEntryByPull(ctx, pr.ID)
	if err != nil {
		log.Error("merge queue: merge of %-v: %v", pr, err)
		return
	} else if e == nil {
		return
	}
	if err := recordSkip(ctx, doer, pr, e); err != nil {
		log.Error("merge queue: merge of %-v: %v", pr, err)
	}
	pushQueue(branchKey(e.RepoID, e.BaseBranch))
}

func recordSkip(ctx context.Context, doer *user_model.User, pr *issues_model.PullRequest, e *mergequeue_model.Entry) error {
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return err
	}
	var changed bool
	err := db.WithTx(ctx, func(ctx context.Context) (err error) {
		changed, err = mergequeue_model.EndSkipped(ctx, e.ID, "merged past the merge queue")
		if err != nil || !changed {
			return err
		}
		return audit(ctx, doer, ActionSkip, pr.BaseRepo, nil, of(e.BaseBranch, pr.Index))
	})
	if err != nil || !changed {
		return err
	}
	if err := removeQueueBranch(ctx, pr.BaseRepo, e.QueueBranch); err != nil {
		return err
	}
	others, err := mergequeue_model.LiveEntries(ctx, e.RepoID, e.BaseBranch)
	if err != nil {
		return err
	}
	// a skip of the head can leave the target tree as the next entry was built on, so the clear is needed (022 Rule 2)
	for _, other := range others {
		other.BaseTreeID = ""
		if _, err := mergequeue_model.UpdateLive(ctx, other, "base_tree_id"); err != nil {
			return err
		}
	}
	return nil
}

func (*notifier) IssueChangeStatus(ctx context.Context, _ *user_model.User, _ string, issue *issues_model.Issue, _ *issues_model.Comment, _ bool) {
	changedIssue(ctx, issue)
}

func (*notifier) IssueChangeTitle(ctx context.Context, _ *user_model.User, issue *issues_model.Issue, _ string) {
	changedIssue(ctx, issue)
}

func changedIssue(ctx context.Context, issue *issues_model.Issue) {
	if !issue.IsPull {
		return
	}
	if err := issue.LoadPullRequest(ctx); err != nil {
		log.Error("merge queue: request of issue %d: %v", issue.ID, err)
		return
	}
	pushEntry(ctx, issue.PullRequest.ID)
}

func (*notifier) PullRequestSynchronized(ctx context.Context, _ *user_model.User, pr *issues_model.PullRequest, _, _ string) {
	pushEntry(ctx, pr.ID)
}

func (*notifier) PullRequestChangeTargetBranch(ctx context.Context, _ *user_model.User, pr *issues_model.PullRequest, _ string) {
	pushEntry(ctx, pr.ID)
}

func (*notifier) PushCommits(ctx context.Context, _ *user_model.User, repo *repo_model.Repository, opts *repository.PushUpdateOptions, _ *repository.PushCommits) {
	if queueEnabled(ctx, repo.ID, opts.RefFullName) {
		pushQueue(branchKey(repo.ID, opts.RefFullName.BranchName()))
	}
}

// DeleteRef ends the queue of a target that a git push deleted (D5).
func (*notifier) DeleteRef(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, ref git.RefName) {
	if !queueEnabled(ctx, repo.ID, ref) {
		return
	}
	if err := disableBranch(ctx, doer, repo, ref.BranchName(), "the target branch was deleted"); err != nil {
		log.Error("merge queue: deleted target %s of %-v: %v", ref, repo, err)
	}
}
