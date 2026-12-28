// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package history // slithub: BR-REPO-02-051

import (
	"context"

	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	git_service "gitea.dev/services/git"
)

// MergeBase returns the git merge base of the two refs of a comparison, "" when the histories are unrelated.
// For "..." the compare info already holds it; for ".." it is computed (the base commit is fetched into the head repository).
func MergeBase(ctx context.Context, ci *git_service.CompareInfo) string {
	if !ci.DirectComparison() {
		return ci.CompareBase
	}
	base, err := git.MergeBase(ctx, ci.HeadGitRepo, ci.BaseCommitID, ci.HeadCommitID)
	if err != nil {
		log.Debug("MergeBase of %s and %s: %v", ci.BaseCommitID, ci.HeadCommitID, err)
		return ""
	}
	return base
}
