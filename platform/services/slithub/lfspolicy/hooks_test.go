// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package lfspolicy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHooksCallPolicy: every sink that stores a new LFS object or meta object asks the policy (contract D15). It
// guards the mirror, migration and association sinks, which have no acceptance test.
func TestHooksCallPolicy(t *testing.T) {
	for _, h := range [][2]string{
		{"services/lfs/server.go", "func getAuthenticatedRepository("},
		{"services/repository/files/update.go", "func writeRepoObjectForModify("},
		{"services/repository/files/update.go", "func writeRepoObjectForRename("},
		{"services/pull/lfs.go", "func LFSPush("},
		{"services/repository/fork.go", "func ForkRepository("},
		{"services/repository/generate.go", "git_model.CopyLFS("},
		{"services/mirror/mirror_pull.go", "func runSync("},
		{"services/repository/migrate.go", "func MigrateRepositoryGitData("},
		{"routers/web/repo/setting/lfs.go", "func LFSAutoAssociate("},
	} {
		src, err := os.ReadFile(filepath.Join("..", "..", "..", h[0]))
		require.NoError(t, err)
		body := string(src)
		if strings.HasPrefix(h[1], "func ") {
			i := strings.Index(body, h[1])
			require.GreaterOrEqual(t, i, 0, "%s: %s", h[0], h[1])
			body = body[i:]
			if j := strings.Index(body, "\n}\n"); j >= 0 {
				body = body[:j]
			}
		} else {
			i := strings.Index(body, h[1])
			require.GreaterOrEqual(t, i, 0, "%s: %s", h[0], h[1])
			body = body[max(0, i-200):i]
		}
		assert.Contains(t, body, "slithub_lfspolicy.", "%s: %s", h[0], h[1])
	}
}
