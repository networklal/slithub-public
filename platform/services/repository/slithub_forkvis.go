// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository // slithub: BR-CR-08-005

import (
	"context"
	"fmt"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/modules/log"
	slithub_repopolicy "gitea.dev/services/slithub/repopolicy"
)

// maxForkDepth bounds the walk down a chain of forks, a robustness limit and not a policy (A-50).
const maxForkDepth = 10

// repairPageSize is the page of RepairForkVisibility.
const repairPageSize = 100

// slithubForkPrivate is slithub_repopolicy.ForkPrivate for the fork of base: the rule value for its owner.
func slithubForkPrivate(ctx context.Context, base, fork *repo_model.Repository) (bool, error) {
	if err := fork.LoadOwner(ctx); err != nil {
		return false, err
	}
	return slithub_repopolicy.ForkPrivate(ctx, base, fork.Owner)
}

// EnforceForkVisibility makes repo private when it is a fork that exposes more than its source, then does the same
// for each fork of repo, depth first, at most maxForkDepth levels. It only makes forks private, never public
// (BR-CR-08-005, D12). MakeRepoPrivate does the upstream side work of a repository that becomes private.
func EnforceForkVisibility(ctx context.Context, repo *repo_model.Repository) error {
	return enforceForkVisibility(ctx, repo, 0)
}

func enforceForkVisibility(ctx context.Context, repo *repo_model.Repository, depth int) error {
	if depth > maxForkDepth {
		return nil
	}
	if repo.IsFork && !repo.IsPrivate {
		if err := repo.GetBaseRepo(ctx); err != nil {
			return fmt.Errorf("GetBaseRepo[%d]: %w", repo.ID, err)
		}
		if repo.BaseRepo != nil {
			private, err := slithubForkPrivate(ctx, repo.BaseRepo, repo)
			if err != nil {
				return err
			}
			if private {
				if err := MakeRepoPrivate(ctx, repo, true); err != nil {
					return fmt.Errorf("MakeRepoPrivate[%d]: %w", repo.ID, err)
				}
			}
		}
	}
	forks, err := repo_model.GetRepositoriesByForkID(ctx, repo.ID)
	if err != nil {
		return fmt.Errorf("GetRepositoriesByForkID[%d]: %w", repo.ID, err)
	}
	for _, fork := range forks {
		if err := enforceForkVisibility(ctx, fork, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// EnforceOwnerForks calls EnforceForkVisibility for every repository of the owner (the owner's visibility changed).
func EnforceOwnerForks(ctx context.Context, ownerID int64) error {
	var last int64
	for {
		var repos []*repo_model.Repository
		if err := db.GetEngine(ctx).Where("owner_id = ? AND id > ?", ownerID, last).OrderBy("id").Limit(repairPageSize).Find(&repos); err != nil {
			return err
		}
		for _, repo := range repos {
			last = repo.ID
			if err := EnforceForkVisibility(ctx, repo); err != nil {
				return err
			}
		}
		if len(repos) < repairPageSize {
			return nil
		}
	}
}

// RepairForkVisibility makes private every fork that exposes more than its source (RF-5, D13). It runs at each
// start and changes nothing once every fork complies. It pages by id and never fails: a fork that cannot be
// repaired is logged and skipped, because mustInitCtx stops the whole instance on an error.
func RepairForkVisibility(ctx context.Context) error {
	var last int64
	for {
		var forks []*repo_model.Repository
		if err := db.GetEngine(ctx).Where("is_fork = ? AND is_private = ? AND id > ?", true, false, last).OrderBy("id").Limit(repairPageSize).Find(&forks); err != nil {
			log.Error("fork visibility repair: list: %v", err)
			return nil
		}
		for _, fork := range forks {
			last = fork.ID
			wasPrivate := fork.IsPrivate
			if err := EnforceForkVisibility(ctx, fork); err != nil {
				log.Error("fork visibility repair: repository %d: %v", fork.ID, err)
			} else if !wasPrivate && fork.IsPrivate {
				log.Info("fork visibility repair: repository %d made private", fork.ID)
			}
		}
		if len(forks) < repairPageSize {
			return nil
		}
	}
}
