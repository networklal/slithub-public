// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package readmeindex fills the README copy of models/slithub/repoindex (W18-SEARCH01a SA-17).
package readmeindex

import (
	"context"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	slithub_repoindex_model "gitea.dev/models/slithub/repoindex"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"

	"xorm.io/builder"
)

// Internal robustness bounds no operator sets (A-50, R9, SEC-05). Variables so that a test can lower them.
var (
	maxReadmeBytes      = 65536
	readmeBackfillBatch = 1000
)

// pick returns the root README of the commit, the first by name; nil without one.
func pick(ctx context.Context, gitRepo *git.Repository, commit *git.Commit) (*git.TreeEntry, error) {
	entries, err := commit.Tree().ListEntries(ctx, gitRepo)
	if err != nil {
		return nil, err
	}
	entries = slices.DeleteFunc(entries, func(e *git.TreeEntry) bool {
		name := strings.ToLower(e.Name())
		return (!e.IsRegular() && !e.IsExecutable()) || (name != "readme" && !strings.HasPrefix(name, "readme."))
	})
	if len(entries) == 0 {
		return nil, nil
	}
	return slices.MinFunc(entries, func(a, b *git.TreeEntry) int { return strings.Compare(a.Name(), b.Name()) }), nil
}

// clean makes the first bytes of a file storable: no NUL, no half character at the cut, and nothing when the rest
// is not text.
func clean(data []byte, cut bool) string {
	s := strings.ReplaceAll(string(data), "\x00", "")
	if cut {
		for i := 0; i < utf8.UTFMax-1 && s != ""; i++ {
			if r, size := utf8.DecodeLastRuneInString(s); r != utf8.RuneError || size != 1 {
				break
			}
			s = s[:len(s)-1]
		}
	}
	if !utf8.ValidString(s) {
		return ""
	}
	return s
}

func read(ctx context.Context, gitRepo *git.Repository, commit *git.Commit) (string, error) {
	entry, err := pick(ctx, gitRepo, commit)
	if err != nil || entry == nil {
		return "", err
	}
	rc, err := entry.Blob(gitRepo).DataAsync(ctx)
	if err != nil {
		return "", err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, int64(maxReadmeBytes)+1))
	if err != nil {
		return "", err
	}
	cut := len(data) > maxReadmeBytes
	return clean(data[:min(len(data), maxReadmeBytes)], cut), nil
}

// Update stores the README of commit, the head of the default branch; a removed README stores an empty text.
func Update(ctx context.Context, repo *repo_model.Repository, gitRepo *git.Repository, commit *git.Commit) error {
	content, err := read(ctx, gitRepo, commit)
	if err != nil {
		return err
	}
	return slithub_repoindex_model.Upsert(ctx, repo.ID, commit.ID.String(), content)
}

type work struct {
	RepoID   int64
	CommitID string
}

// RunBackfill indexes up to readmeBackfillBatch repositories whose row is missing or behind the default branch.
func RunBackfill(ctx context.Context) error {
	if _, err := db.GetEngine(ctx).Where(builder.NotIn("repo_id", builder.Select("id").From("repository"))).
		Delete(new(slithub_repoindex_model.RepoReadme)); err != nil {
		return err
	}
	var todo []work
	if err := db.GetEngine(ctx).Table("repository").
		Select("repository.id AS repo_id, branch.commit_id AS commit_id").
		Join("INNER", "branch", "branch.repo_id = repository.id AND branch.name = repository.default_branch").
		Join("LEFT", "slithub_repo_readme", "slithub_repo_readme.repo_id = repository.id").
		Where(builder.And(
			builder.Or(builder.IsNull{"slithub_repo_readme.repo_id"}, builder.Expr("slithub_repo_readme.commit_id <> branch.commit_id")),
			builder.Eq{"repository.is_empty": false, "branch.is_deleted": false},
			slithub_repodeletion_model.NotPendingCond("repository.id"))).
		OrderBy("repository.id").Limit(readmeBackfillBatch).Find(&todo); err != nil {
		return err
	}
	for _, w := range todo {
		if err := ctx.Err(); err != nil {
			return err
		}
		content, err := readAt(ctx, w)
		if err != nil {
			// an empty text moves the next run on
			log.Error("slithub readme index of repository %d: %v", w.RepoID, err)
		}
		if err := slithub_repoindex_model.Upsert(ctx, w.RepoID, w.CommitID, content); err != nil {
			return err
		}
	}
	return nil
}

func readAt(ctx context.Context, w work) (string, error) {
	repo, err := repo_model.GetRepositoryByID(ctx, w.RepoID)
	if err != nil {
		return "", err
	}
	gitRepo, err := git.OpenRepository(ctx, repo.CodeStorageRepo())
	if err != nil {
		return "", err
	}
	defer gitRepo.Close()
	commit, err := gitRepo.GetCommit(ctx, w.CommitID)
	if err != nil {
		return "", err
	}
	return read(ctx, gitRepo, commit)
}
