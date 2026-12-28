// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package automerge cancels a scheduled auto-merge with a recorded reason and decides who may cancel it
// (contract W18-CR05b, BR-CR-05-014). It imports models and modules only, so services/pull may import it.
package automerge

import (
	"context"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	pull_model "gitea.dev/models/pull"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
)

// Stored data shown on the request, in English like the base review dismissal message.
const (
	ReasonPush    = "Auto-merge was cancelled because new commits were pushed."
	ReasonTarget  = "Auto-merge was cancelled because the target branch was changed."
	ReasonBlocked = "Auto-merge was cancelled because the user who set it can no longer sign in."
)

// Cancel deletes the schedule of the request and writes one timeline entry holding reason. It returns false and
// writes nothing when the request has no schedule.
func Cancel(ctx context.Context, doer *user_model.User, pr *issues_model.PullRequest, reason string) (bool, error) {
	cancelled := false
	err := db.WithTx(ctx, func(ctx context.Context) error {
		n, err := pull_model.DeleteScheduledAutoMerge(ctx, pr.ID)
		if err != nil || n == 0 {
			return err
		}
		if err := pr.LoadIssue(ctx); err != nil {
			return err
		}
		if err := pr.LoadBaseRepo(ctx); err != nil {
			return err
		}
		if doer == nil {
			doer = user_model.NewGhostUser()
		}
		_, err = issues_model.CreateComment(ctx, &issues_model.CreateCommentOptions{
			Type:    issues_model.CommentTypePRUnScheduledToAutoMerge,
			Doer:    doer,
			Repo:    pr.BaseRepo,
			Issue:   pr.Issue,
			Content: reason,
		})
		cancelled = err == nil
		return err
	})
	return cancelled && err == nil, err
}

// CancelIfHeadMoves cancels the schedule when the head branch no longer is at refs/pull/N/head. It fails closed:
// a commit it cannot read counts as moved. On an error the caller must not move the ref.
func CancelIfHeadMoves(ctx context.Context, doerID int64, pr *issues_model.PullRequest) error {
	scheduled, _, err := pull_model.GetScheduledMergeByPullID(ctx, pr.ID)
	if err != nil || !scheduled || !headMoved(ctx, pr) {
		return err
	}
	_, doer, err := user_model.GetPossibleUserByID(ctx, doerID)
	if err != nil {
		doer = nil // Cancel records the ghost user
	}
	_, err = Cancel(ctx, doer, pr, ReasonPush)
	return err
}

func headMoved(ctx context.Context, pr *issues_model.PullRequest) bool {
	ref, head, err := func() (string, string, error) {
		if err := pr.LoadBaseRepo(ctx); err != nil {
			return "", "", err
		}
		if err := pr.LoadHeadRepo(ctx); err != nil || pr.HeadRepo == nil {
			return "", "", err
		}
		ref, err := git.GetFullCommitID(ctx, pr.BaseRepo, pr.GetGitHeadRefName())
		if err != nil {
			return "", "", err
		}
		head, err := git.GetFullCommitID(ctx, pr.HeadRepo, git.BranchPrefix+pr.HeadBranch)
		return ref, head, err
	}()
	if err != nil {
		log.Error("auto-merge: read head of %-v: %v", pr, err)
	}
	return err != nil || ref == "" || ref != head
}

// MayCancel is true for the user who set the schedule, the author of the request and a user with code write.
func MayCancel(ctx context.Context, doer *user_model.User, pr *issues_model.PullRequest, perm access_model.Permission, schedulerID int64) bool {
	if doer == nil {
		return false
	}
	if perm.CanWrite(unit.TypeCode) {
		return true
	}
	// all Actions runs share one (negative) user ID, so it names no scheduler and no author
	if doer.ID <= 0 {
		return false
	}
	if doer.ID == schedulerID {
		return true
	}
	if err := pr.LoadIssue(ctx); err != nil {
		log.Error("auto-merge: load issue of %-v: %v", pr, err)
		return false
	}
	return pr.Issue.IsPoster(doer.ID) // false for a migrated request
}

// ShowCancel is true when the page needs its own cancel button: the user may cancel but has no merge form.
func ShowCancel(ctx context.Context, doer *user_model.User, pr *issues_model.PullRequest, perm access_model.Permission, hasPermToMerge bool) bool {
	if hasPermToMerge {
		return false
	}
	scheduled, schedule, err := pull_model.GetScheduledMergeByPullID(ctx, pr.ID)
	if err != nil {
		log.Error("auto-merge: get schedule of %-v: %v", pr, err)
		return false
	}
	return scheduled && MayCancel(ctx, doer, pr, perm, schedule.DoerID)
}
