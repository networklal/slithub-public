// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package gittest moves the refs of a test repository without its hooks, so that a test can write a race as an
// order: the push happened, the push job did not run yet (BR-CR-04-020).
package gittest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gitea.dev/modules/setting"

	"github.com/stretchr/testify/require"
)

// Repo is one repository of the test fixtures.
type Repo struct {
	t          testing.TB
	dir, index string
}

// Open opens "<owner>/<name>.git" below the repository root.
func Open(t testing.TB, path string) *Repo {
	return &Repo{t: t, dir: filepath.Join(setting.RepoRootPath, filepath.FromSlash(path)), index: filepath.Join(t.TempDir(), "index")}
}

func (r *Repo) run(stdin string, args ...string) string {
	c := exec.Command("git", args...)
	c.Dir = r.dir
	c.Stdin = strings.NewReader(stdin)
	c.Env = append(os.Environ(), "GIT_INDEX_FILE="+r.index, "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := c.Output()
	require.NoError(r.t, err, "git %v", args)
	return strings.TrimSpace(string(out))
}

// ID is the commit of a ref.
func (r *Repo) ID(ref string) string { return r.run("", "rev-parse", ref) }

// Commit writes the tree of parent with the files changed as a child of parent.
func (r *Repo) Commit(parent string, files map[string]string) string {
	r.run("", "read-tree", parent)
	for name, content := range files {
		r.run("", "update-index", "--add", "--cacheinfo", "100644,"+r.run(content, "hash-object", "-w", "--stdin")+","+name)
	}
	return r.run("", "commit-tree", r.run("", "write-tree"), "-m", "x23a", "-p", parent)
}

// Set points every ref at the commit.
func (r *Repo) Set(commit string, refs ...string) {
	for _, ref := range refs {
		r.run("", "update-ref", ref, commit)
	}
}

// Delete removes the ref.
func (r *Repo) Delete(ref string) { r.run("", "update-ref", "-d", ref) }
