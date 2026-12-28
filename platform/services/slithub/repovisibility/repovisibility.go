// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package repovisibility is the one change of a repository's visibility level for REST, web and the push option
// (contract W18-REPO01b 4.3; BR-REPO-01-030, BR-REPO-01-031).
package repovisibility

import (
	"context"
	"fmt"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	model "gitea.dev/models/slithub/repovisibility"
	user_model "gitea.dev/models/user"
	issue_indexer "gitea.dev/modules/indexer/issues"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	repo_service "gitea.dev/services/repository"
	slithub_invite "gitea.dev/services/slithub/invite"
	slithub_repopolicy "gitea.dev/services/slithub/repopolicy"
)

// setInternal is replaced by a test to fail the row write.
var setInternal = model.SetInternal

// FromPrivateFlag is the level the legacy private flag means under owner (D4).
func FromPrivateFlag(owner *user_model.User, private bool) model.Level {
	switch {
	case private:
		return model.Private
	case owner.Visibility == structs.VisibleTypeLimited:
		return model.Internal
	}
	return model.Public
}

// View is the effective level of repo and the ceiling of its owner.
func View(ctx context.Context, repo *repo_model.Repository) (*structs.SlithubRepoVisibility, error) {
	if err := repo.LoadOwner(ctx); err != nil {
		return nil, err
	}
	level, err := model.Of(ctx, repo.ID, repo.IsPrivate, repo.Owner.Visibility)
	if err != nil {
		return nil, err
	}
	return &structs.SlithubRepoVisibility{Visibility: string(level), Ceiling: string(model.Ceiling(repo.Owner.Visibility))}, nil
}

// checkFork refuses (T3) a level that opens a fork beyond its upstream.
func checkFork(ctx context.Context, repo *repo_model.Repository, target model.Level) error {
	if !repo.IsFork || target == model.Private {
		return nil
	}
	if err := repo.GetBaseRepo(ctx); err != nil {
		return err
	}
	base := repo.BaseRepo
	if base == nil {
		return nil
	}
	if err := base.LoadOwner(ctx); err != nil {
		return err
	}
	upstream, err := model.Of(ctx, base.ID, base.IsPrivate, base.Owner.Visibility)
	if err != nil {
		return err
	}
	private, err := slithub_repopolicy.ForkPrivate(ctx, base, repo.Owner)
	if err != nil {
		return err
	}
	if private || target.Rank() > upstream.Rank() {
		return util.ErrorWrap(util.ErrUnprocessableContent, "visibility: rule fork_ceiling: a fork cannot be more open than its upstream %s", base.FullName())
	}
	return nil
}

// CheckRules is every rule of a change except the shares (the settings page offers only the levels it allows).
func CheckRules(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, target model.Level) error {
	if target.Rank() == 0 {
		return util.ErrorWrap(util.ErrUnprocessableContent, "visibility: rule level: must be one of private, internal, public")
	}
	if err := repo.LoadOwner(ctx); err != nil {
		return err
	}
	if err := checkFork(ctx, repo, target); err != nil {
		return err
	}
	if err := slithub_repopolicy.CheckVisibility(ctx, doer, repo); err != nil {
		return err
	}
	if setting.Repository.ForcePrivate && !doer.IsAdmin && target != model.Private {
		return util.ErrorWrap(util.ErrUnprocessableContent, "visibility: rule force_private: only site administrators may make a repository internal or public on this instance")
	}
	return model.CeilingError(repo.Owner, target)
}

// Check is CheckRules and the share rule of BR-ORG-02-027, without writing.
func Check(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, target model.Level) error {
	if err := CheckRules(ctx, doer, repo, target); err != nil {
		return err
	}
	return slithub_invite.CheckRepoVisibilityChange(ctx, doer, repo, target == model.Private)
}

// detach makes a standalone repository of each direct fork the change from prev to target must not reach (D7).
func detach(ctx context.Context, repo *repo_model.Repository, prev, target model.Level) error {
	if prev == target {
		return nil
	}
	forks, err := repo_model.GetRepositoriesByForkID(ctx, repo.ID)
	if err != nil {
		return err
	}
	for _, fork := range forks {
		if target.Rank() < prev.Rank() {
			if err := fork.LoadOwner(ctx); err != nil {
				return err
			}
			level, err := model.Of(ctx, fork.ID, fork.IsPrivate, fork.Owner.Visibility)
			if err != nil {
				return err
			}
			if level.Rank() <= target.Rank() {
				continue
			}
		} else if !fork.IsPrivate {
			continue
		}
		if err := repo_service.ConvertForkToNormalRepository(ctx, fork); err != nil {
			return fmt.Errorf("ConvertForkToNormalRepository[%d]: %w", fork.ID, err)
		}
	}
	return nil
}

// Change checks and applies a level change: forks detached, the private bit and the internal row in one
// transaction, stars and watchers erased, one audit event. A target equal to the stored level writes nothing.
func Change(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, target model.Level) error {
	if err := Check(ctx, doer, repo, target); err != nil {
		return err
	}
	internal, err := model.Stored(ctx, repo.ID)
	if err != nil {
		return err
	}
	stored := model.Effective(repo.IsPrivate, internal, structs.VisibleTypePublic)
	if stored == target {
		return nil
	}
	prev := model.Effective(repo.IsPrivate, internal, repo.Owner.Visibility)
	if err := detach(ctx, repo, prev, target); err != nil {
		return err
	}

	wasPrivate, private := repo.IsPrivate, target == model.Private
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		// the row first: the fork rule and the export file in SetRepoVisibilityNoAudit read the final level
		if err := setInternal(ctx, repo.ID, target == model.Internal); err != nil {
			return err
		}
		if private != wasPrivate {
			return repo_service.SetRepoVisibilityNoAudit(ctx, repo, private)
		}
		return repo_service.CheckDaemonExportOK(ctx, repo)
	}); err != nil {
		repo.IsPrivate = wasPrivate
		return err
	}

	// recorded first: the level is committed, and a failure below must not lose the event (R8)
	audit.Record(ctx, audit_model.RepositoryVisibility, repo, "visibility", string(target), "before", string(prev), "after", string(target)) // slithub: BR-GOV-02-001
	issue_indexer.UpdateRepoIndexer(ctx, repo.ID)
	if err := repo_service.EnforceForkVisibility(ctx, repo); err != nil {
		return err
	}
	if err := repo_model.ClearRepoStars(ctx, repo.ID); err != nil {
		return err
	}
	if err := repo_model.ClearRepoWatches(ctx, repo.ID); err != nil {
		return err
	}
	// a caller that saves the whole row afterwards must not write the old counters back
	fresh, err := repo_model.GetRepositoryByID(ctx, repo.ID)
	if err != nil {
		return err
	}
	repo.NumStars, repo.NumWatches, repo.NumForks = fresh.NumStars, fresh.NumWatches, fresh.NumForks
	return nil
}
