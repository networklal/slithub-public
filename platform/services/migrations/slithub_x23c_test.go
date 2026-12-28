// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations // slithub: BR-MIG-01-007

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	base "gitea.dev/modules/migration"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/storage"
	"gitea.dev/modules/test"
	repo_service "gitea.dev/services/repository"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-MIG-01-007: the hooks are there right after the clones, so a later failure leaves no unguarded repository.
func TestImportHooksBeforeLaterSteps(t *testing.T) {
	defer test.MockVariableValue(&setting.ImportLocalPaths, true)()
	unittest.PrepareTestEnv(t) // removes the repository files an earlier import test left
	repo, err := importPrivate(t, false, "o@example.com", "o@example.com", base.MigrateOptions{Wiki: true, LFS: true, LFSEndpoint: "ftp://x/y"})
	require.ErrorContains(t, err, "unable to determine LFS endpoint")
	for _, storageRepo := range []git.RepositoryFacade{repo.CodeStorageRepo(), repo.WikiStorageRepo()} {
		findings, err := git.CheckDelegateHooks(t.Context(), storageRepo)
		require.NoError(t, err)
		assert.Empty(t, findings)
	}
}

type retrySource struct {
	*PlainGitDownloader
	fail bool
}

func (s *retrySource) GetMilestones(context.Context) ([]*base.Milestone, error) {
	return []*base.Milestone{{Title: "m1", State: "open", Created: time.Now()}}, nil
}

func (s *retrySource) GetLabels(context.Context) ([]*base.Label, error) {
	return []*base.Label{{Name: "bug", Color: "ff0000"}, {Name: "docs", Color: "00ff00"}}, nil
}

func (s *retrySource) GetReleases(context.Context) ([]*base.Release, error) {
	size, count := 4, 0
	return []*base.Release{{TagName: "v1", Name: "v1", Created: time.Now(), Published: time.Now(), Assets: []*base.ReleaseAsset{{
		Name: "notes.txt", Size: &size, DownloadCount: &count, Created: time.Now(),
		DownloadFunc: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("note")), nil },
	}}}}, nil
}

func (s *retrySource) GetIssues(_ context.Context, page, _ int) ([]*base.Issue, bool, error) {
	if page == 1 {
		return []*base.Issue{{Number: 1, Title: "one", State: "open", PosterName: "p", Milestone: "m1", Created: time.Now(), Updated: time.Now()}}, false, nil
	}
	if s.fail {
		return nil, false, errors.New("page 2 failed")
	}
	return nil, true, nil
}

// BR-MIG-01-007: a retry starts clean.
func TestRetryImportsOnce(t *testing.T) {
	defer test.MockVariableValue(&setting.ImportLocalPaths, true)()
	unittest.PrepareTestEnv(t) // removes the repository files an earlier import test left
	ctx := t.Context()
	require.NoError(t, repo_service.Init(ctx))
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	doer.AllowImportLocal = true
	source := privateSource(t, "o@example.com", "")
	require.NoError(t, exec.Command("git", "-C", source, "update-ref", "refs/tags/v1", "refs/heads/main").Run())
	opts := base.MigrateOptions{CloneAddr: source, RepoName: "retried", Milestones: true, Labels: true, Releases: true, Issues: true}
	run := func(fail bool) error {
		downloader := &retrySource{PlainGitDownloader: NewPlainGitDownloader("o", "r", source), fail: fail}
		return migrateRepository(ctx, doer, downloader, NewGiteaLocalUploader(ctx, doer, doer.Name, "retried"), opts, nil)
	}
	load := func() *repo_model.Repository {
		return unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{OwnerID: doer.ID, LowerName: "retried"})
	}
	asset := func(repoID int64) string {
		var list []*repo_model.Attachment
		require.NoError(t, db.GetEngine(ctx).Join("INNER", "`release`", "`release`.id = `attachment`.release_id").
			Where("`release`.repo_id = ?", repoID).Find(&list))
		require.Len(t, list, 1)
		return list[0].RelativePath()
	}

	require.ErrorContains(t, run(true), "page 2 failed")
	repo := load()
	first := asset(repo.ID)
	_, err := storage.Attachments.Stat(first)
	require.NoError(t, err)

	opts.MigrateToRepoID = repo.ID
	require.NoError(t, run(false))
	repo = load()
	for name, bean := range map[string]any{
		"milestone": &issues_model.Milestone{}, "release": &repo_model.Release{}, "issue": &issues_model.Issue{},
	} {
		n, err := db.GetEngine(ctx).Where("repo_id = ?", repo.ID).Count(bean)
		require.NoError(t, err)
		assert.EqualValues(t, 1, n, name)
	}
	labels, err := db.GetEngine(ctx).Where("repo_id = ?", repo.ID).Count(&issues_model.Label{})
	require.NoError(t, err)
	assert.EqualValues(t, 2, labels)
	assert.Equal(t, 1, repo.NumMilestones)
	assert.Equal(t, 1, repo.NumIssues)
	assert.Equal(t, repo_model.RepositoryReady, repo.Status)
	_, err = storage.Attachments.Stat(first)
	assert.Error(t, err, "the asset of the first run is gone")
	_, err = storage.Attachments.Stat(asset(repo.ID))
	assert.NoError(t, err)
}
