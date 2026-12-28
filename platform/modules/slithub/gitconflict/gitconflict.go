// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package gitconflict holds the git plumbing of the web conflict resolution (BR-CR-05-025). It works in a
// temporary bare repository that reads the objects of the real repositories through alternates.
package gitconflict

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/util"
)

// Workspace is one temporary bare repository.
type Workspace struct {
	path string
	repo *git.Repository
}

// NewWorkspace initialises a bare repository at path that also reads objectDirs.
func NewWorkspace(ctx context.Context, path, objectFormat string, objectDirs ...string) (*Workspace, error) {
	if err := git.InitRepositoryLocal(ctx, path, true, objectFormat); err != nil {
		return nil, err
	}
	info := filepath.Join(path, "objects", "info")
	if err := os.MkdirAll(info, 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(info, "alternates"), []byte(strings.Join(objectDirs, "\n")+"\n"), 0o600); err != nil {
		return nil, err
	}
	repo, err := git.OpenRepositoryLocal(ctx, path)
	if err != nil {
		return nil, err
	}
	return &Workspace{path: path, repo: repo}, nil
}

// Close closes the repository; the caller removes the directory.
func (w *Workspace) Close() { _ = w.repo.Close() }

// Path is the directory of the workspace, the source of a push.
func (w *Workspace) Path() string { return w.path }

// Repo addresses the workspace for git commands.
func (w *Workspace) Repo() gitrepo.RepositoryFacade { return gitrepo.RepositoryUnmanaged(w.path) }

// Git is the opened workspace.
func (w *Workspace) Git() *git.Repository { return w.repo }

// Entry is one conflicted path of a scan: the mode and the object of each stage that exists.
type Entry struct {
	Path         string
	Mode2, Mode3 string
	Stages       map[int]string
}

// Scan is the result of a three-way merge.
type Scan struct {
	Clean   bool
	Tree    string
	Entries []*Entry
}

// Scan merges theirs into ours. It keeps at most maxPaths+1 conflicted paths.
func (w *Workspace) Scan(ctx context.Context, ours, theirs string, maxPaths int) (*Scan, error) {
	// the configured marker style wins over any other git config, so Parse reads a known format
	cmd := gitcmd.NewCommand("merge-tree", "--write-tree", "-z", "--no-messages").
		AddConfig("merge.conflictStyle", "merge").
		AddDynamicArguments(ours, theirs)
	res := &Scan{}
	stdout, stdoutClose := cmd.MakeStdoutPipe()
	defer stdoutClose()
	cmd.WithPipelineFunc(func(gitcmd.Context) error {
		scanner := bufio.NewScanner(stdout)
		scanner.Split(util.BufioScannerSplit(0))
		byPath := map[string]*Entry{}
		for scanner.Scan() {
			line := scanner.Text()
			if res.Tree == "" {
				res.Tree = line
				continue
			}
			// <mode> SP <object> SP <stage> TAB <path>
			meta, path, ok := strings.Cut(line, "\t")
			fields := strings.Fields(meta)
			if !ok || len(fields) != 3 {
				continue
			}
			stage, err := strconv.Atoi(fields[2])
			if err != nil {
				return fmt.Errorf("merge-tree stage %q: %w", fields[2], err)
			}
			e := byPath[path]
			if e == nil {
				if len(res.Entries) > maxPaths {
					continue // drain the rest of the output
				}
				e = &Entry{Path: path, Stages: map[int]string{}}
				byPath[path] = e
				res.Entries = append(res.Entries, e)
			}
			e.Stages[stage] = fields[1]
			switch stage {
			case 2:
				e.Mode2 = fields[0]
			case 3:
				e.Mode3 = fields[0]
			}
		}
		return scanner.Err()
	})
	err := cmd.WithRepo(w.Repo()).RunWithStderr(ctx)
	switch {
	case err == nil:
		res.Clean = true
	case !gitcmd.IsErrorExitCode(err, 1):
		return nil, fmt.Errorf("run merge-tree: %w", err)
	}
	if res.Tree == "" {
		return nil, errors.New("run merge-tree: no tree")
	}
	return res, nil
}

// Read returns the bytes of blob; ok is false when it holds more than limit bytes.
func (w *Workspace) Read(ctx context.Context, blob *git.Blob, limit int64) (data []byte, ok bool, err error) {
	if blob.Size(ctx) > limit {
		return nil, false, nil
	}
	// Size answers 0 on an error, so the read is bounded too
	data, err = blob.GetBlobBytes(ctx, limit+1)
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return nil, false, nil
	}
	return data, true, nil
}

// File is one resolved file of the merge commit.
type File struct {
	Path, Mode string
	Content    []byte
}

// Commit writes the commit of tree with files put at their paths and the given parents. It is not signed.
func (w *Workspace) Commit(ctx context.Context, tree string, files []File, parents []string, sig *git.Signature, message string) (string, error) {
	when := sig.When
	if when.IsZero() {
		when = time.Now()
	}
	env := append(os.Environ(),
		"GIT_INDEX_FILE="+filepath.Join(w.path, "slithub-index"),
		"GIT_AUTHOR_NAME="+sig.Name, "GIT_AUTHOR_EMAIL="+sig.Email, "GIT_AUTHOR_DATE="+when.Format(time.RFC3339),
		"GIT_COMMITTER_NAME="+sig.Name, "GIT_COMMITTER_EMAIL="+sig.Email, "GIT_COMMITTER_DATE="+when.Format(time.RFC3339),
	)
	run := func(cmd *gitcmd.Command) (string, error) {
		out, _, err := cmd.WithEnv(env).WithRepo(w.Repo()).RunStdString(ctx)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(out), nil
	}
	if _, err := run(gitcmd.NewCommand("read-tree").AddDynamicArguments(tree)); err != nil {
		return "", fmt.Errorf("read-tree: %w", err)
	}
	for _, f := range files {
		blob, err := run(gitcmd.NewCommand("hash-object", "-w", "--stdin").WithStdinBytes(f.Content))
		if err != nil {
			return "", fmt.Errorf("hash-object: %w", err)
		}
		if _, err := run(gitcmd.NewCommand("update-index", "--add", "--replace", "--cacheinfo").AddDynamicArguments(f.Mode + "," + blob + "," + f.Path)); err != nil {
			return "", fmt.Errorf("update-index: %w", err)
		}
	}
	newTree, err := run(gitcmd.NewCommand("write-tree"))
	if err != nil {
		return "", fmt.Errorf("write-tree: %w", err)
	}
	cmd := gitcmd.NewCommand("commit-tree", "--no-gpg-sign").AddDynamicArguments(newTree)
	for _, p := range parents {
		cmd.AddOptionValues("-p", p)
	}
	id, err := run(cmd.WithStdinBytes([]byte(message + "\n")))
	if err != nil {
		return "", fmt.Errorf("commit-tree: %w", err)
	}
	return id, nil
}
