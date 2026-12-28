// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package linkeditem lists the work items a change request references and says when a merge closes them
// (BR-CR-01-012, W18-CR01a). It imports models and modules only, so services/pull may import it.
package linkeditem

import (
	"context"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/references"
)

// maxLinkedItems bounds the sidebar block (SEC-05, A-50: no operator sets it).
var maxLinkedItems = 50

// maxReferenceRows bounds the reference comments read for one change request; one item may hold several,
// so an item first referenced after them is not listed (SEC-05).
var maxReferenceRows = 1000

// ForPull returns the issues the change request issue references, in reference order, that viewer may read and
// keep accepts (nil keeps all). The block is display only: an error is logged and hides what it concerns.
func ForPull(ctx context.Context, viewer *user_model.User, issue *issues_model.Issue, keep func(*repo_model.Repository) bool) []*issues_model.Issue {
	var comments []*issues_model.Comment
	if err := db.GetEngine(ctx).Cols("issue_id").
		Where("ref_repo_id = ? AND ref_issue_id = ? AND ref_action <> ?", issue.RepoID, issue.ID, references.XRefActionNeutered).
		In("type", issues_model.CommentTypeIssueRef, issues_model.CommentTypeCommentRef, issues_model.CommentTypePullRef).
		Asc("id").Limit(maxReferenceRows).Find(&comments); err != nil {
		log.Warn("linked items of issue %d: %v", issue.ID, err)
		return nil
	}
	ids := make([]int64, len(comments))
	for i, c := range comments {
		ids[i] = c.IssueID
	}
	// keepOrder also drops the repeated IDs
	issues, err := issues_model.GetIssuesByIDs(ctx, ids, true)
	if err == nil {
		_, err = issues.LoadRepositories(ctx)
	}
	if err != nil {
		log.Warn("linked items of issue %d: %v", issue.ID, err)
		return nil
	}

	visible := map[int64]bool{}
	readable := func(repo *repo_model.Repository) bool {
		if ok, seen := visible[repo.ID]; seen {
			return ok
		}
		ok := false
		if pending, err := slithub_repodeletion_model.IsPending(ctx, repo.ID); err != nil {
			log.Warn("linked items: pending deletion of repository %d: %v", repo.ID, err)
		} else if !pending {
			if perm, err := access_model.GetDoerRepoPermission(ctx, repo, viewer); err != nil {
				log.Warn("linked items: permission in repository %d: %v", repo.ID, err)
			} else {
				ok = perm.CanRead(unit.TypeIssues) && (keep == nil || keep(repo))
			}
		}
		visible[repo.ID] = ok
		return ok
	}

	var out []*issues_model.Issue
	for _, item := range issues {
		if len(out) == maxLinkedItems {
			break
		}
		if !item.IsPull && item.Repo != nil && readable(item.Repo) {
			out = append(out, item)
		}
	}
	return out
}

// ClosesOnMerge is true when the change request targets the default branch (LR-12). It is false on a load error.
func ClosesOnMerge(ctx context.Context, pr *issues_model.PullRequest) bool {
	if err := pr.LoadBaseRepo(ctx); err != nil {
		log.Error("close on merge: load base repository of %-v: %v", pr, err)
		return false
	}
	return pr.BaseBranch == pr.BaseRepo.DefaultBranch
}
