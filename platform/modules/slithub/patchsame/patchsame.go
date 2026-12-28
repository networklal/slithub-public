// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package patchsame decides whether a push left the change of a change request as it was (BR-CR-04-020 Rule 2).
package patchsame

import (
	"context"
	"fmt"
	"strings"

	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
)

// Same reports whether newHead carries on newBase exactly the change oldHead carried on its merge base with baseRef.
// Two things must hold. A clean three-way replay of the old change on newBase gives the tree of newHead, so that
// whitespace, binary and submodule edits, a hunk moved to an equal block and a merge that adds something all differ.
// And both patches have one patch ID (line numbers left out), so that a part the target took over counts as a change.
// An error means "not known": the caller treats it as changed.
func Same(ctx context.Context, repo git.RepositoryFacade, baseRef, newBase, oldHead, newHead string) (bool, error) {
	oldBase, err := output(ctx, repo, gitcmd.NewCommand("merge-base").AddDynamicArguments(baseRef, oldHead))
	if err != nil {
		return false, fmt.Errorf("merge base of the old head: %w", err)
	}
	replayed, conflict, _, err := git.MergeTree(ctx, repo, newBase, oldHead, oldBase)
	if err != nil || conflict {
		return false, err
	}
	tree, err := output(ctx, repo, gitcmd.NewCommand("rev-parse", "--verify").AddDynamicArguments(newHead+"^{tree}"))
	if err != nil || tree != replayed {
		return false, err
	}
	before, err := patchID(ctx, repo, oldBase, oldHead)
	if err != nil {
		return false, err
	}
	after, err := patchID(ctx, repo, newBase, newHead)
	return err == nil && before == after, err
}

func output(ctx context.Context, repo git.RepositoryFacade, cmd *gitcmd.Command) (string, error) {
	out, _, err := cmd.WithRepo(repo).RunStdString(ctx)
	return strings.TrimSpace(out), err
}

// patchID streams the diff into git patch-id, so a large change is never held in memory.
func patchID(ctx context.Context, repo git.RepositoryFacade, from, to string) (string, error) {
	diff := gitcmd.NewCommand("diff", "--no-renames", "--ignore-submodules=none", "--submodule=short", "--no-ext-diff", "--no-textconv", "--no-color", "--unified=3").
		AddDynamicArguments(from, to)
	reader, closeReader := diff.MakeStdoutPipe()
	defer closeReader()
	var id string
	err := diff.WithRepo(repo).WithPipelineFunc(func(c gitcmd.Context) (err error) {
		id, err = output(c, repo, gitcmd.NewCommand("patch-id", "--verbatim").WithStdinCopy(reader))
		return err
	}).RunWithStderr(ctx)
	if err != nil {
		return "", fmt.Errorf("patch ID of %s..%s: %w", from, to, err)
	}
	return id, nil
}
