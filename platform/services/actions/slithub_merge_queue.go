// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actions // slithub: BR-CR-05-020

import (
	"context"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	api "gitea.dev/modules/structs"
	webhook_module "gitea.dev/modules/webhook"
)

// NotifyMergeQueue starts the merge_queue workflows of a queue branch. doer is the user who added the entry; foreign
// is true when the queue commit holds fork or AGit content. The runs exist when it returns.
func NotifyMergeQueue(ctx context.Context, repo *repo_model.Repository, doer *user_model.User, queueBranch string, foreign bool, p *api.SlithubMergeQueuePayload) {
	input := newNotifyInput(repo, doer, webhook_module.HookEventMergeQueue).WithRef(git.RefNameFromBranch(queueBranch).String()).WithPayload(p)
	input.SlithubForeign = foreign
	input.Notify(ctx)
}

// MergeQueueRuns sums up the merge_queue runs of one queue commit.
type MergeQueueRuns struct {
	Unfinished bool     // a run is not done
	NotPassed  []string // workflow files of done runs that are neither success nor skipped
	Contexts   []string // status contexts of the jobs of these runs
	Open       bool     // an unfinished run has a job that is still to expand, so more contexts may come
}

// GetMergeQueueRuns reads the merge_queue runs of a commit.
func GetMergeQueueRuns(ctx context.Context, repoID int64, commitID string) (*MergeQueueRuns, error) {
	res := &MergeQueueRuns{}
	runs, err := db.Find[actions_model.ActionRun](ctx, actions_model.FindRunOptions{RepoID: repoID, CommitSHA: commitID, TriggerEvent: "merge_queue"})
	if err != nil {
		return nil, err
	}
	for _, run := range runs {
		done := run.Status.IsDone()
		if !done {
			res.Unfinished = true
		} else if !run.Status.IsSuccess() && !run.Status.IsSkipped() {
			res.NotPassed = append(res.NotPassed, run.WorkflowID)
		}
		jobs, err := actions_model.GetLatestAttemptJobsByRun(ctx, run)
		if err != nil {
			return nil, err
		}
		scopedPrefix := ""
		if run.IsScopedRun {
			scopedPrefix = actions_model.ScopedStatusContextPrefix(ctx, run.WorkflowRepoID)
		}
		for _, job := range jobs {
			if !done && (job.IsMatrixDeferred || job.IsReusableCaller) {
				res.Open = true
			}
			res.Contexts = append(res.Contexts, slithubStatusContextName(run, job, "merge_queue", scopedPrefix))
		}
	}
	return res, nil
}
