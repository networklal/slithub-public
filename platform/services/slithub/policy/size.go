// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package policy enforces the instance policies of group 13-ADMIN-03: repository size cap, global Git hooks,
// job token policy, package forwarding and the integration allowlist (contract S2).
package policy

import (
	"context"
	"fmt"
	"strings"

	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/modules/git"
	"gitea.dev/modules/private"
	"gitea.dev/modules/slithub/registry"
	slithub_setting "gitea.dev/services/slithub/setting"
)

const mebibyte = 1 << 20

// deletionsOnly reports whether every ref of the push is a deletion (new ID all zeros).
func deletionsOnly(opts *private.HookOptions) bool {
	for _, id := range opts.NewCommitIDs {
		if strings.Trim(id, "0") != "" {
			return false
		}
	}
	return true
}

// CheckRepoSize returns the refusal text when the push would take the repository over repo.max_size_mb (D4):
// the size is the repository directory (incoming quarantine objects included) plus its LFS objects. A push of
// deletions only and wiki pushes pass (BR-ADMIN-03-002 #4, #5; BR-REPO-07-010 #3, #4).
func CheckRepoSize(ctx context.Context, repo *repo_model.Repository, opts *private.HookOptions) (string, error) {
	if opts.IsWiki {
		return "", nil
	}
	s, err := slithub_setting.ScopeOfRepo(ctx, repo)
	if err != nil {
		return "", err
	}
	capMB := registry.Int(registry.KeyRepoMaxSizeMB, s)
	if capMB <= 0 || deletionsOnly(opts) {
		return "", nil
	}
	size, err := git.CalcRepositorySize(repo)
	if err != nil {
		return "", err
	}
	lfs, err := git_model.GetRepoLFSSize(ctx, repo.ID)
	if err != nil {
		return "", err
	}
	size += lfs
	if size <= capMB*mebibyte {
		return "", nil
	}
	return fmt.Sprintf("Push refused: repository %s would be %d MiB, over its size limit of %d MiB (rule %s)",
		repo.FullName(), (size+mebibyte-1)/mebibyte, capMB, registry.KeyRepoMaxSizeMB), nil
}
