// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package codeowner holds the slithub code-owner rules: one CODEOWNERS loader, the last-deciding-line match and the
// direct-push refusal (BR-REPO-06-015, BR-REPO-06-019).
package codeowner

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/gitcap"
)

// Files are the CODEOWNERS paths, in lookup order; the first one found wins.
var Files = []string{"CODEOWNERS", "docs/CODEOWNERS", ".gitea/CODEOWNERS"}

// matchBudget caps the time one push spends matching rules against paths (SEC-05); a variable so a test can spend it.
var matchBudget = 2 * time.Second

var errBudget = fmt.Errorf("%w: code owner matching exceeded its time budget", ErrUnevaluable)

// decide gives the deciding line of path: the last line whose pattern matches it. A "!" line decides only the paths it
// matches (A-365): they are excluded; a path no line matches stays unowned.
func decide(rules []*issues_model.CodeOwnerRule, path string, deadline time.Time) (rule *issues_model.CodeOwnerRule, excluded bool, err error) {
	for i := len(rules) - 1; i >= 0; i-- {
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return nil, false, errBudget
		}
		matched, err := rules[i].Rule.MatchString(path)
		if err != nil {
			return nil, false, err // a match timeout: fail closed
		}
		if !matched {
			continue
		}
		if rules[i].Negative {
			return nil, true, nil
		}
		return rules[i], false, nil
	}
	return nil, false, nil
}

// Decide gives the deciding line of path (nil when nobody owns it) and whether a "!" line excludes it.
func Decide(rules []*issues_model.CodeOwnerRule, path string) (*issues_model.CodeOwnerRule, bool, error) {
	return decide(rules, path, time.Time{})
}

// Match returns the distinct deciding lines of paths in file order; complete is false when the deadline passed or a
// match timed out (fail closed).
func Match(rules []*issues_model.CodeOwnerRule, paths []string, deadline time.Time) (deciding []*issues_model.CodeOwnerRule, complete bool) {
	seen := map[*issues_model.CodeOwnerRule]bool{}
	for _, p := range paths {
		r, _, err := decide(rules, p, deadline)
		if err != nil {
			log.Warn("CODEOWNERS matching for %q failed: %v", p, err)
			return nil, false
		}
		if r != nil {
			seen[r] = true
		}
	}
	for _, r := range rules {
		if seen[r] {
			deciding = append(deciding, r)
		}
	}
	return deciding, true
}

// maxDiffOutput caps the path list of one diff held in memory (A-50 robustness constant, LR-94): above it the push is
// refused.
const maxDiffOutput = 64 << 20

// changedPaths lists the paths that differ between base and newID, a rename under its old and its new path.
func changedPaths(ctx context.Context, gitRepo *git.Repository, env []string, base, newID string) ([]string, error) {
	out, err := gitcap.Output(ctx, gitcmd.NewCommand("diff-tree", "-r", "-z", "--name-only", "--no-renames").
		AddDynamicArguments(base, newID).WithRepo(gitRepo).WithEnv(env), maxDiffOutput)
	if err != nil {
		return nil, err
	}
	var paths []string
	for p := range strings.SplitSeq(string(out), "\x00") {
		if p != "" {
			paths = append(paths, p)
		}
	}
	return paths, nil
}

// RefusePush returns the first path of a direct push to branchName that is owned by code owners ("" when none, and
// then CODEOWNERS paths count as owned). The owners come from one base commit the pusher does not control: the old
// tip, or for a new branch its start commit; an error means refuse (fail closed).
func RefusePush(ctx context.Context, gitRepo *git.Repository, env []string, branchName, oldID, newID string) (string, error) {
	base := oldID
	if strings.Trim(oldID, "0") == "" {
		var err error
		if base, err = gitRepo.GetCommitBranchStart(ctx, env, branchName, newID); err != nil {
			return "", err
		}
		if base == "" {
			return "", fmt.Errorf("cannot find the start commit of %s", newID)
		}
	}
	commit, err := gitRepo.GetCommit(ctx, base)
	if err != nil {
		return "", err
	}
	paths, err := changedPaths(ctx, gitRepo, env, base, newID)
	if err != nil {
		return "", err
	}
	deadline := Deadline()
	rules, err := Rules(ctx, gitRepo, commit, deadline)
	if err != nil {
		return "", err
	}
	for _, p := range paths {
		if len(rules) == 0 {
			break
		}
		r, excluded, err := decide(rules, p, deadline)
		if err != nil {
			return "", err
		}
		if !excluded && r != nil && len(r.Users)+len(r.Teams) > 0 {
			return p, nil
		}
	}
	for _, p := range paths {
		if slices.Contains(Files, p) {
			return p, nil
		}
	}
	return "", nil
}
