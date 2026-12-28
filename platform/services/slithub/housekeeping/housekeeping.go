// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package housekeeping runs git gc on one repository on demand (contract W18-REPO01a D12, BR-REPO-01-041).
package housekeeping

import (
	"context"
	"sync"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/graceful"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	repo_service "gitea.dev/services/repository"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// ActionRepoHousekeeping is recorded for every accepted call, also one that finds a run already going.
var ActionRepoHousekeeping = audit_model.Define("repo_housekeeping_start", "Started housekeeping of repository {scope}.")

// run is a variable so a test can block it. GitGcRepo logs its own failure and raises a repository notice.
var run = func(ctx context.Context, repo *repo_model.Repository, timeout time.Duration) {
	_ = repo_service.GitGcRepo(ctx, repo, timeout, gitcmd.ToTrustedCmdArgs(setting.Git.GCArgs))
}

// running holds the IDs of the repositories with a run going on in this process.
// shortcut: per process, move to a global lock when more than one instance serves the repositories
var running sync.Map

// maxRuns bounds the git gc processes of this package; the other accepted runs wait. Internal robustness constant (A-50).
const maxRuns = 1

var slots = make(chan struct{}, maxRuns)

// Start records the call, then starts git gc in the background unless one already runs or waits for the repository.
// Only an administrator of the repository may call it (R5). If the record fails, nothing starts.
func Start(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) error {
	perm, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
	if err != nil {
		return err
	}
	if doer == nil || !perm.IsAdmin() {
		return util.NewPermissionDeniedErrorf("housekeeping: rule admin: only administrators of %s may start housekeeping", repo.FullName())
	}
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTx(ctx, doer, ActionRepoHousekeeping, audit.ScopeFromRepository(repo), nil, nil)
	}); err != nil {
		return err
	}
	if _, busy := running.LoadOrStore(repo.ID, struct{}{}); busy {
		return nil
	}
	go graceful.GetManager().RunWithShutdownContext(func(shutdownCtx context.Context) {
		defer running.Delete(repo.ID)
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		case <-shutdownCtx.Done():
			return
		}
		// the repository may be deleted or renamed during the wait
		current, err := repo_model.GetRepositoryByID(shutdownCtx, repo.ID)
		if err != nil {
			if !repo_model.IsErrRepoNotExist(err) {
				log.Error("housekeeping: GetRepositoryByID(%d): %v", repo.ID, err)
			}
			return
		}
		timeout := time.Duration(setting.Git.Timeout.GC) * time.Second
		runCtx, cancel := context.WithTimeout(shutdownCtx, timeout) // GitGcRepo ignores its timeout argument
		defer cancel()
		run(runCtx, current, timeout)
	})
	return nil
}
