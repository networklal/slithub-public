// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations // slithub: BR-MIG-01-007

import (
	"context"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	system_model "gitea.dev/models/system"
	"gitea.dev/modules/storage"
	issue_service "gitea.dev/services/issue"
)

// slithubClearFailedRun removes the rows a failed import stored in repo, so that a retry brings every item once.
// The counters are reset on repo itself: a later update writes all columns of this struct.
func slithubClearFailedRun(ctx context.Context, repo *repo_model.Repository) error {
	var paths []string
	err := db.WithTx(ctx, func(ctx context.Context) (err error) {
		if paths, err = issue_service.DeleteIssuesByRepoID(ctx, repo.ID); err != nil {
			return err
		}
		if err := issues_model.DeleteLabelsByRepoID(ctx, repo.ID); err != nil {
			return err
		}
		var attachments []*repo_model.Attachment
		if err := db.GetEngine(ctx).Join("INNER", "`release`", "`release`.id = `attachment`.release_id").
			Where("`release`.repo_id = ?", repo.ID).Find(&attachments); err != nil {
			return err
		}
		for _, a := range attachments {
			paths = append(paths, a.RelativePath())
			if _, err := db.GetEngine(ctx).ID(a.ID).Delete(new(repo_model.Attachment)); err != nil {
				return err
			}
		}
		if err := db.DeleteBeans(ctx,
			&issues_model.Milestone{RepoID: repo.ID},
			&repo_model.Release{RepoID: repo.ID},
			&repo_model.Mirror{RepoID: repo.ID},
		); err != nil {
			return err
		}
		repo.NumIssues, repo.NumClosedIssues, repo.NumPulls, repo.NumClosedPulls = 0, 0, 0, 0
		repo.NumMilestones, repo.NumClosedMilestones = 0, 0
		return repo_model.UpdateRepositoryColsNoAutoTime(ctx, repo,
			"num_issues", "num_closed_issues", "num_pulls", "num_closed_pulls", "num_milestones", "num_closed_milestones")
	})
	if err != nil {
		return err
	}
	for _, path := range paths {
		system_model.RemoveStorageWithNotice(ctx, storage.Attachments, "Delete attachment of a failed import", path)
	}
	return nil
}
