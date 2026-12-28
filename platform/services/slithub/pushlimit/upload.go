// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushlimit

import (
	"context"
	"fmt"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/modules/slithub/registry"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// CapBytes is the size limit of a web upload or release attachment of repository repoID: the smaller of
// upstreamBytes and push.file_block_mb when that is above 0 (0 = off). A scope error keeps upstreamBytes (A-55).
func CapBytes(ctx context.Context, repoID, upstreamBytes int64) int64 {
	block := blockMB(ctx, repoID)
	if block <= 0 || (upstreamBytes >= 0 && upstreamBytes <= block*mebibyte) {
		return upstreamBytes
	}
	return block * mebibyte
}

// UploadRefusal is the 413 text of a web upload above push.file_block_mb.
func UploadRefusal(ctx context.Context, repoID int64) string {
	return fmt.Sprintf("file: rule push.file_block_mb: the file is larger than %d MiB", blockMB(ctx, repoID))
}

func blockMB(ctx context.Context, repoID int64) int64 {
	repo, err := repo_model.GetRepositoryByID(ctx, repoID)
	if err != nil {
		return 0
	}
	s, err := slithub_setting.ScopeOfRepo(ctx, repo)
	if err != nil {
		return 0
	}
	return registry.Int(registry.KeyPushFileBlockMB, s)
}
