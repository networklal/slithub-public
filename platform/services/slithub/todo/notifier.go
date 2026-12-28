// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package todo

import (
	"context"
	"fmt"

	actions_model "gitea.dev/models/actions"
	activities_model "gitea.dev/models/activities"
	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/globallock"
	"gitea.dev/modules/log"
	notify_service "gitea.dev/services/notify"
)

func init() {
	notify_service.RegisterNotifier(new(notifier))
}

// notifier raises the to-do of a failed pipeline (BR-SEARCH-04-027, RS-15).
type notifier struct {
	notify_service.NullNotifier
}

func (*notifier) WorkflowRunStatusUpdate(ctx context.Context, repo *repo_model.Repository, sender *user_model.User, run *actions_model.ActionRun) {
	if run == nil || run.Status != actions_model.StatusFailure {
		return
	}
	if err := PipelineFailed(ctx, repo, sender, run.CommitSHA); err != nil {
		log.Error("slithub to-do of failed pipeline on %s: %v", run.CommitSHA, err)
	}
}

// PipelineFailed makes the failed commit a pending to-do of sender: one row per user, repository and commit. Nothing is
// written when sender is unknown, the actions or ghost user, a bot, or may not read the repository's Actions.
func PipelineFailed(ctx context.Context, repo *repo_model.Repository, sender *user_model.User, commitSHA string) error {
	if repo == nil || sender == nil || sender.ID <= 0 || sender.IsTypeBot() || commitSHA == "" {
		return nil
	}
	if !access_model.CheckRepoUnitUser(ctx, repo, sender, unit.TypeActions) {
		return nil
	}
	// the lookup and the write are one step: two failing workflows of one push must leave one row (RS-15)
	err := globallock.LockAndDo(ctx, fmt.Sprintf("slithub_todo_pipeline_%d_%d_%s", sender.ID, repo.ID, commitSHA), func(ctx context.Context) error {
		n := new(activities_model.Notification)
		has, err := db.GetEngine(ctx).Where("user_id = ? AND repo_id = ? AND source = ? AND commit_id = ?",
			sender.ID, repo.ID, activities_model.NotificationSourceCommit, commitSHA).Get(n)
		if err != nil {
			return err
		}
		if has {
			n.Status, n.UpdatedBy = activities_model.NotificationStatusUnread, sender.ID
			_, err = db.GetEngine(ctx).ID(n.ID).Cols("status", "updated_by").Update(n)
			return err
		}
		return db.Insert(ctx, &activities_model.Notification{
			UserID: sender.ID, RepoID: repo.ID, Status: activities_model.NotificationStatusUnread,
			Source: activities_model.NotificationSourceCommit, CommitID: commitSHA, UpdatedBy: sender.ID,
		})
	})
	if err != nil {
		return err
	}
	notify_service.NotificationCountChange(ctx, sender.ID)
	return nil
}

// PrepareConflictCheck is read before a mergeability check stores its result: it answers whether the stored row of pr
// held a conflict. A read error counts as true (no raise). It also clears the in-memory conflict list of a result that
// is not a conflict, so the update stores the empty list (two base paths return before they reset it).
func PrepareConflictCheck(ctx context.Context, pr *issues_model.PullRequest) bool {
	was := true
	if stored, err := issues_model.GetPullRequestByID(ctx, pr.ID); err != nil {
		log.Error("slithub to-do conflict check of pull request %d: %v", pr.ID, err)
	} else {
		was = len(stored.ConflictedFiles) > 0
	}
	if pr.Status != issues_model.PullRequestStatusConflict {
		pr.ConflictedFiles = nil
	}
	return was
}

// ConflictRaised sets the author's to-do unread on a transition into conflict of a change request that is not merged
// (updated > 0). A recheck that stays in conflict leaves a done to-do done (RS-16).
// shortcut: a conflict without listed files re-raises on each recheck, store the raised state if this shows up.
func ConflictRaised(ctx context.Context, pr *issues_model.PullRequest, wasConflicted bool, updated int64) {
	if pr.Status != issues_model.PullRequestStatusConflict || updated <= 0 || wasConflicted {
		return
	}
	if err := pr.LoadIssue(ctx); err != nil {
		log.Error("slithub to-do conflict of pull request %d: %v", pr.ID, err)
		return
	}
	if pr.Issue.PosterID <= 0 { // the actions or ghost user as author: a receiver of 0 or less would broadcast to every watcher
		return
	}
	ids, err := activities_model.CreateOrUpdateIssueNotifications(ctx, pr.IssueID, 0, 0, pr.Issue.PosterID)
	if err != nil {
		log.Error("slithub to-do conflict of pull request %d: %v", pr.ID, err)
		return
	}
	for _, id := range ids {
		notify_service.NotificationCountChange(ctx, id)
	}
}
