// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package mirror holds the per-repository mirror switch and the SSH side of push mirrors (contract W18-REPO03b D11
// to D14, BR-REPO-03-024, -029).
package mirror

import (
	"context"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
)

func switchedOn(repoID int64) bool {
	return registry.Bool(registry.KeyMirrorRepoEnabled, registry.Scope{Kind: registry.ScopeRepo, ID: repoID})
}

// Enabled reports whether mirroring runs for repo: instance-wide, or re-enabled by an administrator.
func Enabled(_ context.Context, repo *repo_model.Repository) bool {
	return setting.Mirror.Enabled || (repo != nil && switchedOn(repo.ID))
}

// NewPushAllowed reports whether a new push mirror may be added to repo.
func NewPushAllowed(_ context.Context, repo *repo_model.Repository) bool {
	return !setting.Mirror.DisableNewPush || (repo != nil && switchedOn(repo.ID))
}

// SyncAllowed reports whether a queued sync may run: id is a push mirror ID when isPush, else a repository ID.
func SyncAllowed(ctx context.Context, isPush bool, id int64) bool {
	if setting.Mirror.Enabled {
		return true
	}
	if isPush {
		m, has, err := db.GetByID[repo_model.PushMirror](ctx, id)
		if err != nil || !has {
			if err != nil {
				log.Error("SyncAllowed: push mirror %d: %v", id, err)
			}
			return false
		}
		id = m.RepoID
	}
	return switchedOn(id)
}
