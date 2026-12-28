// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package wikipage

import (
	"context"
	"slices"
	"strings"

	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
)

// maxHistorySteps bounds the rename checks of one history, a guard against a crafted repository.
const maxHistorySteps = 100

// Change is one file of a commit: status A, M, D or R, and the old path of a rename.
type Change struct {
	Status        byte
	Path, OldPath string
}

// Changes lists what a commit did to files, with renames paired (RW-13).
func Changes(ctx context.Context, gitRepo *git.Repository, commitID string) ([]Change, error) {
	out, _, err := gitcmd.NewCommand("diff-tree", "-r", "-M", "--root", "--no-commit-id", "--name-status", "-z").
		AddDynamicArguments(commitID).WithRepo(gitRepo).RunStdString(ctx)
	if err != nil {
		return nil, err
	}
	fields := strings.Split(strings.TrimSuffix(out, "\x00"), "\x00")
	var changes []Change
	for i := 0; i+1 < len(fields); i += 2 {
		if fields[i] == "" {
			continue
		}
		c := Change{Status: fields[i][0], Path: fields[i+1]}
		if (c.Status == 'R' || c.Status == 'C') && i+2 < len(fields) {
			c.OldPath, c.Path = c.Path, fields[i+2]
			i++
		}
		changes = append(changes, c)
	}
	return changes, nil
}

func logPath(ctx context.Context, gitRepo *git.Repository, revision, gitPath string, addedOnly bool) ([]string, error) {
	cmd := gitcmd.NewCommand("--literal-pathspecs", "log", "--format=%H")
	if addedOnly {
		cmd.AddArguments("--no-renames", "--diff-filter=A")
	}
	out, _, err := cmd.AddDynamicArguments(revision).AddDashesAndList(gitPath).WithRepo(gitRepo).RunStdString(ctx)
	if err != nil {
		return nil, err
	}
	return strings.Fields(out), nil
}

// PageCommits returns the commits of a page, newest first, followed across renames. "git log --follow" is not
// used: it also follows copies, so a page made from a template would list the template's commits.
func PageCommits(ctx context.Context, gitRepo *git.Repository, revision, gitPath string) ([]string, error) {
	var result []string
	seen := map[string]bool{}
	keep := func(ids []string) {
		for _, id := range ids {
			if !seen[id] {
				seen[id] = true
				result = append(result, id)
			}
		}
	}
	steps := 0
	for {
		list, err := logPath(ctx, gitRepo, revision, gitPath, false)
		if err != nil {
			return nil, err
		}
		added, err := logPath(ctx, gitRepo, revision, gitPath, true)
		if err != nil {
			return nil, err
		}
		renamed := false
		for _, id := range added {
			if steps >= maxHistorySteps {
				break
			}
			steps++
			changes, err := Changes(ctx, gitRepo, id)
			if err != nil {
				return nil, err
			}
			i := slices.IndexFunc(changes, func(c Change) bool { return c.Status == 'R' && c.Path == gitPath })
			end := slices.Index(list, id)
			if i < 0 || end < 0 {
				continue
			}
			keep(list[:end+1])
			revision, gitPath, renamed = id+"^", changes[i].OldPath, true
			break
		}
		if !renamed {
			keep(list)
			return result, nil
		}
	}
}
