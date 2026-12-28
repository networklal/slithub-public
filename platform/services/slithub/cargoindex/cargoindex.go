// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package cargoindex keeps the addresses stored in cargo index repositories on the address the registries give
// (contract S50b 4.4, BR-ADMIN-08-011).
package cargoindex

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	repodeletion_model "gitea.dev/models/slithub/repodeletion"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/contenthost"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/system"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	cargo_service "gitea.dev/services/packages/cargo"
	slithub_audit "gitea.dev/services/slithub/audit"

	"xorm.io/builder"
)

const (
	maxConfigBytes = 4096 // a config.json the platform writes is three short fields
	maxFailedNames = 20   // repository names kept in the state for the configuration page
)

// ActionRewrite is the audit action of a run that changed or failed to change an index.
var ActionRewrite = audit_model.Define("cargo_index_rewrite", "Rewrote the addresses in cargo index repositories.")

// State is the app_state item of the last complete run.
type State struct {
	URL         string // the address applied by the last complete run, "" after a stopped run
	Previous    string // the different address before it
	SwitchAt    int64  // change time of the switch at the start of that run
	At          timeutil.TimeStamp
	Updated     int
	FailedCount int
	Failed      []string
}

// Name is the key of the state item.
func (*State) Name() string { return "slithub.cargo-index-hosts" }

// Last reads the stored state.
func Last(ctx context.Context) (*State, error) {
	state := &State{}
	return state, system.AppState.Get(ctx, state)
}

// registryState is a variable so that a test can change the switch during a run.
var registryState = contenthost.RegistryState

var errStopped = errors.New("the switch changed during the run")

// RunDue rewrites the index repositories when the address or the switch changed since the last complete run. An
// administrator who starts the task gets a full check, which is the retry after a failure.
func RunDue(ctx context.Context, doer *user_model.User) error {
	old, err := Last(ctx)
	if err != nil {
		return err
	}
	want, switchAt := registryState()
	if old.URL == want && old.SwitchAt == switchAt && (doer == nil || doer.ID <= 0) {
		return nil
	}

	// the addresses the platform itself used: anything else in an index was set by its owner and stays
	ours := []string{old.URL, old.Previous, setting.AppURL}
	if base := contenthost.RegistryBase(); base != nil {
		ours = append(ours, base.String())
	}
	ours = slices.DeleteFunc(ours, func(a string) bool { return a == "" })

	run := &State{URL: want, Previous: old.Previous, SwitchAt: switchAt}
	if old.URL != "" && old.URL != want {
		run.Previous = old.URL
	}
	// an archived repository and one pending deletion are read-only, also for a task (BR-ORG-01-028 #1)
	writable := builder.Eq{"lower_name": cargo_service.IndexRepositoryName, "is_archived": false}.
		And(repodeletion_model.NotPendingCond("id"))
	err = db.Iterate(ctx, writable, func(ctx context.Context, repo *repo_model.Repository) error {
		rewritten, err := rewrite(ctx, repo, ours, want)
		switch {
		case err != nil:
			log.Error("slithub cargo index of repository %d: %v", repo.ID, err)
			run.FailedCount++
			if len(run.Failed) < maxFailedNames {
				owner := repo.OwnerName
				if path, ok := grouptree.PathOf(repo.OwnerID); ok { // a subgroup: the path, not the internal name
					owner = path
				}
				run.Failed = append(run.Failed, owner+"/"+repo.Name)
			}
		case rewritten:
			run.Updated++
		}
		if nowURL, nowAt := registryState(); nowURL != want || nowAt != switchAt {
			return errStopped
		}
		return nil
	})
	if errors.Is(err, errStopped) {
		run.URL, run.SwitchAt = "", old.SwitchAt // the next tick makes a full check
	} else if err != nil {
		return err
	}

	run.At = timeutil.TimeStampNow()
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := system.AppState.Set(ctx, run); err != nil {
			return err
		}
		if run.Updated == 0 && run.FailedCount == 0 {
			return nil
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRewrite, audit_model.EntityRef{Type: audit_model.ScopeSystem},
			map[string]any{"url": old.URL},
			map[string]any{"url": want, "updated": run.Updated, "failed": run.FailedCount})
	}); err != nil {
		return err
	}
	if run.FailedCount > 0 {
		return fmt.Errorf("%d cargo index repositories could not be rewritten", run.FailedCount)
	}
	return nil
}

// rewrite writes the index configuration of repo again when both its addresses are the platform's own and one of
// them is not want.
func rewrite(ctx context.Context, repo *repo_model.Repository, ours []string, want string) (bool, error) {
	config, err := readConfig(ctx, repo)
	if err != nil || config == nil {
		return false, err
	}
	const path = "api/packages/"
	own := slices.ContainsFunc(ours, func(a string) bool {
		return strings.HasPrefix(config.DownloadURL, a+path) && strings.HasPrefix(config.APIURL, a+path)
	})
	if !own || (strings.HasPrefix(config.DownloadURL, want+path) && strings.HasPrefix(config.APIURL, want+path)) {
		return false, nil
	}
	if err := repo.LoadOwner(ctx); err != nil {
		return false, err
	}
	// the call and doer of the "Initialize index" button
	return true, cargo_service.InitializeIndexRepository(ctx, repo.Owner, repo.Owner)
}

// readConfig returns the config.json of the default branch, nil when the repository is not an index. Empty means
// that the branch does not exist in Git: the is_empty column is cleared only after the push.
func readConfig(ctx context.Context, repo *repo_model.Repository) (*cargo_service.Config, error) {
	gitRepo, err := git.OpenRepository(ctx, repo)
	if err != nil {
		return nil, err
	}
	defer gitRepo.Close()

	commit, err := gitRepo.GetBranchCommit(ctx, repo.DefaultBranch)
	if errors.Is(err, util.ErrNotExist) {
		return nil, nil //nolint:nilnil // not an index
	} else if err != nil {
		return nil, err
	}
	content, err := commit.GetFileContent(ctx, gitRepo, cargo_service.ConfigFileName, maxConfigBytes+1)
	if errors.Is(err, util.ErrNotExist) {
		return nil, nil //nolint:nilnil // not an index
	} else if err != nil {
		return nil, err
	}
	config := &cargo_service.Config{}
	if len(content) > maxConfigBytes || json.Unmarshal([]byte(content), config) != nil || config.DownloadURL == "" {
		return nil, nil //nolint:nilnil // not an index
	}
	return config, nil
}
