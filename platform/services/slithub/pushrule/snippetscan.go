// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule

import (
	"context"

	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/slithub/gitcap"
	"gitea.dev/modules/slithub/registry"
)

// SecretIn returns the name of the first secret pattern found in b, else "" (BR-COLLAB-03-029).
func SecretIn(b []byte) string { return findSecret(b) }

// ScanCommits is Findings for the commits shas of a repository without hooks: no rev-list, no environment
// (BR-COLLAB-03-029).
func ScanCommits(ctx context.Context, repo gitrepo.RepositoryFacade, shas []string, limit int) ([]Finding, error) {
	if limit <= 0 {
		return nil, nil
	}
	scanMax := registry.Int(registry.KeyPushSecretScanMaxBytes, registry.Scope{Kind: registry.ScopeInstance})
	return scanShas(func(cmd *gitcmd.Command) ([]byte, error) {
		return gitcap.Output(ctx, cmd.WithRepo(repo), max(maxGitOutput, scanMax))
	}, scanMax, shas, limit)
}
