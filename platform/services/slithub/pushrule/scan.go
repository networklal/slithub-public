// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule

import (
	"context"
	"strconv"
	"strings"

	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/slithub/registry"
)

// Finding is one secret pattern found in a pushed file (contract S37 section 4, 003). It never holds the matched
// bytes.
type Finding struct {
	Commit, Path, Pattern string
}

// Findings lists the secret patterns in the files added or changed by the commits newID brings (newCommits),
// at most limit findings; blobs larger than push.secret_scan_max_bytes are skipped.
func Findings(ctx context.Context, gitRepo *git.Repository, env []string, newID string, limit int) ([]Finding, error) {
	if limit <= 0 {
		return nil, nil
	}
	c := &compiled{gitRepo: gitRepo, env: env, scanMax: registry.Int(registry.KeyPushSecretScanMaxBytes, registry.Scope{Kind: registry.ScopeInstance})}
	out, err := c.newCommits(ctx, newID)
	if err != nil {
		return nil, err
	}
	return scanShas(func(cmd *gitcmd.Command) ([]byte, error) { return c.git(ctx, cmd) }, c.scanMax, strings.Fields(string(out)), limit)
}

// scanShas lists the secret patterns in the files each commit of shas adds or changes, in that order, at most limit;
// run executes one Git command in the repository.
func scanShas(run func(*gitcmd.Command) ([]byte, error), scanMax int64, shas []string, limit int) ([]Finding, error) {
	var res []Finding
	for _, sha := range shas {
		diff, err := run(diffTree(sha))
		if err != nil {
			return nil, err
		}
		paths, blobs, _ := changedFiles(string(diff))
		for i, p := range paths {
			size, err := run(gitcmd.NewCommand("cat-file", "-s").AddDynamicArguments(blobs[i]))
			if err != nil {
				return nil, err
			}
			n, err := strconv.ParseInt(strings.TrimSpace(string(size)), 10, 64)
			if err != nil {
				return nil, err
			}
			if n > scanMax {
				continue
			}
			blob, err := run(gitcmd.NewCommand("cat-file", "blob").AddDynamicArguments(blobs[i]))
			if err != nil {
				return nil, err
			}
			if name := findSecret(blob); name != "" {
				res = append(res, Finding{Commit: sha, Path: p, Pattern: name})
				if len(res) >= limit {
					return res, nil
				}
			}
		}
	}
	return res, nil
}
