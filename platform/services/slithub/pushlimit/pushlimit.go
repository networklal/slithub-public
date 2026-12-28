// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package pushlimit refuses pushes with a new file at or above push.file_block_mb and warns at push.file_warn_mb
// (S3 D11, BR-PLANS-06-017).
package pushlimit

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"

	mergequeue_model "gitea.dev/models/slithub/mergequeue"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/log"
	"gitea.dev/modules/private"
	"gitea.dev/modules/slithub/pushwarn"
	"gitea.dev/modules/slithub/registry"
	gitea_context "gitea.dev/services/context"
	slithub_setting "gitea.dev/services/slithub/setting"
)

const mebibyte = 1 << 20

// Respond checks the new blobs of every created or updated ref of the push and writes 403 on a refusal or 200 "ok" with
// warning lines; it returns false when it wrote nothing (D11, D12).
func Respond(ctx *gitea_context.PrivateContext, env []string, opts *private.HookOptions) bool {
	if opts.IsWiki {
		return false
	}
	s, err := slithub_setting.ScopeOfRepo(ctx, ctx.Repo.Repository)
	if err != nil {
		ctx.PrivateInternalErrorf("file size: %v", err)
		return true
	}
	warnMB, blockMB := registry.Int(registry.KeyPushFileWarnMB, s), registry.Int(registry.KeyPushFileBlockMB, s)
	threshold := blockMB
	if warnMB > 0 && (threshold == 0 || warnMB < threshold) {
		threshold = warnMB
	}
	if threshold == 0 {
		return false
	}
	tips := newTips(opts)
	if len(tips) == 0 {
		return false
	}
	// one walk for all tips: a walk per ref repeats the shared history once per ref (X21b)
	// --filter-provided-objects: without it a blob that is a tip, or the target of a pushed tag, is never filtered
	out, _, runErr := gitcmd.NewCommand("rev-list", "--objects").
		AddOptionFormat("--filter=blob:limit=%d", threshold*mebibyte).AddArguments("--filter-print-omitted", "--filter-provided-objects", "--no-object-names").
		AddDynamicArguments(tips...).AddArguments("--not", mergequeue_model.NotQueueBranches, "--branches").
		WithRepo(ctx.Repo.GitRepo).WithEnv(env).RunStdString(ctx)
	if runErr != nil {
		ctx.PrivateInternalErrorf("file size: rev-list: %v", runErr)
		return true
	}
	sizes := map[string]int64{}
	for line := range strings.SplitSeq(out, "\n") {
		oid, ok := strings.CutPrefix(line, "~")
		if !ok {
			continue
		}
		sz, _, runErr := gitcmd.NewCommand("cat-file", "-s").AddDynamicArguments(oid).
			WithRepo(ctx.Repo.GitRepo).WithEnv(env).RunStdString(ctx)
		if runErr != nil {
			ctx.PrivateInternalErrorf("file size: cat-file: %v", runErr)
			return true
		}
		if sizes[oid], err = strconv.ParseInt(strings.TrimSpace(sz), 10, 64); err != nil {
			ctx.PrivateInternalErrorf("file size: %v", err)
			return true
		}
	}
	var paths map[string]string // slithub: BR-REPO-07-008
	if len(sizes) > 0 {         // slithub: BR-REPO-07-008
		paths = objectPaths(ctx, ctx.Repo.GitRepo, env, tips, sizes) // slithub: BR-REPO-07-008
	} // slithub: BR-REPO-07-008
	refusal, warnings := judge(sizes, paths, warnMB, blockMB)
	if refusal != "" {
		ctx.PrivateUserErrorf(http.StatusForbidden, "%s", refusal)
		return true
	}
	if len(warnings) == 0 {
		return false
	}
	ctx.PlainText(http.StatusOK, "ok"+pushwarn.Format(warnings))
	return true
}

// newTips lists the new commit of every ref the push creates or updates, in any namespace: branches, tags, AGit
// refs/for/* and the rest (deletions skipped); a wiki push never reaches it (x3 review fix of S3 D11).
func newTips(opts *private.HookOptions) []string {
	var tips []string
	for _, newID := range opts.NewCommitIDs {
		if strings.Trim(newID, "0") != "" {
			tips = append(tips, newID)
		}
	}
	return tips
}

// objectPaths gives one path of each wanted blob in the pushed commits; the walk stops when every one has its path.
// A blob that no path reaches (a tag of a blob) and a read error leave the name out.
func objectPaths(ctx context.Context, repo gitrepo.RepositoryFacade, env, tips []string, wanted map[string]int64) map[string]string {
	cmd := gitcmd.NewCommand("rev-list", "--objects").AddDynamicArguments(tips...).AddArguments("--not", mergequeue_model.NotQueueBranches, "--branches") // the commits of the size walk
	stdout, stdoutClose := cmd.MakeStdoutPipe()
	defer stdoutClose()
	paths := make(map[string]string, len(wanted))
	err := cmd.WithRepo(repo).WithEnv(env).WithPipelineFunc(func(c gitcmd.Context) error {
		if err := scanPaths(stdout, wanted, paths); err != nil {
			return err
		}
		if len(paths) == len(wanted) {
			return c.CancelPipeline(nil)
		}
		return nil
	}).RunWithStderr(ctx)
	if err != nil {
		log.Error("file size: paths: %v", err)
		return nil
	}
	return paths
}

// maxPathBytes is PATH_MAX of Linux: an internal robustness cap of a path in a message (R9 exception).
const maxPathBytes = 4096

// scanPaths reads "rev-list --objects" lines into paths until every wanted object has one.
func scanPaths(r io.Reader, wanted map[string]int64, paths map[string]string) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, mebibyte) // the longest line read; a longer one is an error and the names are left out
	for len(paths) < len(wanted) && sc.Scan() {
		oid, path, _ := strings.Cut(sc.Text(), " ")
		if _, ok := wanted[oid]; ok && path != "" && paths[oid] == "" {
			paths[oid] = printable(strings.Clone(path[:min(len(path), maxPathBytes)]))
		}
	}
	return sc.Err()
}

// printable keeps a pushed file name from writing control and format (bidi) characters into the messages.
func printable(path string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, path)
}

// judge gives the refusal text for blobs at or above blockMB, else one warning per blob at or above warnMB;
// 0 turns each off.
func judge(sizes map[string]int64, paths map[string]string, warnMB, blockMB int64) (refusal string, warnings []string) {
	var refused []string
	for _, oid := range slices.Sorted(maps.Keys(sizes)) {
		n := sizes[oid]
		switch {
		case blockMB > 0 && n >= blockMB*mebibyte:
			line := fmt.Sprintf("Push refused: object %s is %d MiB, at or above the limit of %d MiB per file (rule push.file_block_mb).", oid, n/mebibyte, blockMB)
			if path := paths[oid]; path != "" { // slithub: BR-REPO-07-008
				line += " File: " + path + "." // slithub: BR-REPO-07-008
			} // slithub: BR-REPO-07-008
			refused = append(refused, line)
		case warnMB > 0 && n >= warnMB*mebibyte:
			file := ""                          // slithub: BR-REPO-07-008
			if path := paths[oid]; path != "" { // slithub: BR-REPO-07-008
				file = "; file " + path // slithub: BR-REPO-07-008
			} // slithub: BR-REPO-07-008
			warnings = append(warnings, fmt.Sprintf("object %s is %d MiB, at or above the large-file warning limit of %d MiB (rule push.file_warn_mb)%s; consider Git LFS (git lfs track).", oid, n/mebibyte, warnMB, file))
		}
	}
	if len(refused) > 0 {
		refused = append(refused, `Store large files with Git LFS (large file storage): git lfs track "<pattern>", commit and push again.`)
		return strings.Join(refused, "\n"), nil
	}
	return "", warnings
}
