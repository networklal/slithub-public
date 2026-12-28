// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuebranch_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/references"
	repo_module "gitea.dev/modules/repository"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	pull_service "gitea.dev/services/pull"
	repo_service "gitea.dev/services/repository"
	files_service "gitea.dev/services/repository/files"
	"gitea.dev/services/slithub/issuebranch"
	slithub_refname "gitea.dev/services/slithub/refname"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBranchName(t *testing.T) {
	long := strings.Repeat("a", 80)
	for title, want := range map[string]string{
		"Fix the Login page": "7-fix-the-login-page",
		"a -- b!!":           "7-a-b",
		"###":                "issue-7",
		long:                 "7-" + long[:50],
		long[:49] + " tail":  "7-" + long[:49],
	} {
		assert.Equal(t, want, issuebranch.BranchName(7, title), title)
	}
}

func TestChangeTitle(t *testing.T) {
	defer test.MockVariableValue(&setting.Repository.PullRequest.WorkInProgressPrefixes, []string{"WIP:", ""})()
	assert.Equal(t, "fix", issuebranch.ChangeTitle(&issues_model.Issue{Title: "wip: fix"}))
	assert.Equal(t, "Issue #7", issuebranch.ChangeTitle(&issues_model.Issue{Title: "WIP:", Index: 7}))
}

func user(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func repository(t *testing.T, id int64) *repo_model.Repository {
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})
	require.NoError(t, repo.LoadOwner(t.Context()))
	return repo
}

// removeHooks: the server hooks call the server binary, which a unit test has not built.
func removeHooks(t *testing.T, repo *repo_model.Repository) {
	require.NoError(t, os.RemoveAll(filepath.Join(setting.RepoRootPath, strings.ToLower(repo.OwnerName), strings.ToLower(repo.Name)+".git", "hooks")))
}

// emptyRepository creates a repository without a commit.
func emptyRepository(t *testing.T, name string) *repo_model.Repository {
	doer := user(t, 2)
	repo, err := repo_service.CreateRepositoryDirectly(t.Context(), doer, doer, repo_service.CreateRepoOptions{Name: name, DefaultBranch: "main"}, true)
	require.NoError(t, err)
	removeHooks(t, repo)
	require.True(t, repo.IsEmpty)
	return repo
}

func newIssue(t *testing.T, repo *repo_model.Repository, title string) *issues_model.Issue {
	doer := user(t, 2)
	issue := &issues_model.Issue{RepoID: repo.ID, Repo: repo, Title: title, PosterID: doer.ID, Poster: doer}
	require.NoError(t, issues_model.NewIssue(t.Context(), repo, issue, nil, nil))
	return issue
}

func TestCanStart(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	writer, reader := user(t, 2), user(t, 5)
	repo := repository(t, 1)
	assert.True(t, issuebranch.CanStart(ctx, writer, repo))
	assert.False(t, issuebranch.CanStart(ctx, reader, repo))
	assert.False(t, issuebranch.CanStart(ctx, nil, repo))

	repo.IsArchived = true
	assert.False(t, issuebranch.CanStart(ctx, writer, repo))
	repo.IsArchived, repo.IsMirror = false, true
	assert.False(t, issuebranch.CanStart(ctx, writer, repo))

	_, err := db.GetEngine(ctx).Where("repo_id = ? AND type = ?", 1, unit.TypePullRequests).Delete(new(repo_model.RepoUnit))
	require.NoError(t, err)
	assert.False(t, issuebranch.CanStart(ctx, writer, repository(t, 1)))

	assert.True(t, issuebranch.CanStart(ctx, writer, emptyRepository(t, "canstart-empty")))
}

func prCount(t *testing.T, repoID int64) int64 {
	n, err := db.GetEngine(t.Context()).Where("base_repo_id = ?", repoID).Count(new(issues_model.PullRequest))
	require.NoError(t, err)
	return n
}

func branchCommit(t *testing.T, repo *repo_model.Repository, branch string) (string, error) {
	gitRepo, err := git.OpenRepository(t.Context(), repo)
	require.NoError(t, err)
	defer gitRepo.Close()
	return gitRepo.GetBranchCommitID(t.Context(), branch)
}

func noBranch(t *testing.T, repo *repo_model.Repository, branch string) {
	_, err := branchCommit(t, repo, branch)
	assert.Error(t, err, branch)
	exists, err := git_model.IsBranchExist(t.Context(), repo.ID, branch)
	require.NoError(t, err)
	assert.False(t, exists, branch)
}

func closes(body string, index int64) bool {
	for _, ref := range references.FindAllIssueReferences(body) {
		if ref.Index == index && ref.Action == references.XRefActionCloses {
			return true
		}
	}
	return false
}

func setSeam[T any](t *testing.T, seam *T, value T) {
	old := *seam
	*seam = value
	t.Cleanup(func() { *seam = old })
}

func TestCreate(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	doer := user(t, 2)
	require.NoError(t, repo_service.Init(ctx)) // the queue a branch deletion writes to
	repo := repository(t, 1)
	removeHooks(t, repo)
	issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 1})
	create := func(name string, closeIssue bool) (*issues_model.PullRequest, error) {
		return issuebranch.Create(ctx, doer, repo, issue, name, closeIssue)
	}
	head, err := branchCommit(t, repo, repo.DefaultBranch)
	require.NoError(t, err)

	pr, err := create("from-issue", true)
	require.NoError(t, err)
	tip, err := branchCommit(t, repo, "from-issue")
	require.NoError(t, err)
	assert.Equal(t, head, tip)
	assert.Equal(t, repo.DefaultBranch, pr.BaseBranch)
	assert.Equal(t, "Closes #1", pr.Issue.Content)
	assert.True(t, closes(pr.Issue.Content, 1))

	pr, err = create("from-issue-open", false)
	require.NoError(t, err)
	assert.Equal(t, "Related to #1", pr.Issue.Content)
	assert.False(t, closes(pr.Issue.Content, 1))

	count := prCount(t, 1)
	_, err = create("from-issue", true)
	assert.True(t, git_model.IsErrBranchAlreadyExists(err), "%v", err)
	_, err = create("bad..name", true)
	require.ErrorIs(t, err, issuebranch.ErrInvalidBranchName)
	_, err = create(strings.Repeat("a", 101), true)
	require.ErrorIs(t, err, issuebranch.ErrInvalidBranchName)
	pullIssue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 2})
	_, err = issuebranch.Create(ctx, doer, repo, pullIssue, "from-pull", true)
	require.ErrorIs(t, err, util.ErrNotExist)
	foreign := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 4}) // an issue of repository 2
	_, err = issuebranch.Create(ctx, doer, repo, foreign, "from-foreign", true)
	require.ErrorIs(t, err, util.ErrNotExist)
	assert.Equal(t, count, prCount(t, 1))

	t.Run("draft title", func(t *testing.T) {
		wip := *issue
		wip.Title = "WIP: [WIP] fix"
		pr, err := issuebranch.Create(ctx, doer, repo, &wip, "from-wip", true)
		require.NoError(t, err)
		assert.Equal(t, "fix", pr.Issue.Title)
		assert.False(t, pr.IsWorkInProgress(ctx))
	})

	t.Run("change request refused", func(t *testing.T) {
		setSeam(t, issuebranch.NewPullRequestSeam, func(ctx context.Context, _ *pull_service.NewPullRequestOptions) error {
			// without hooks no branch row is written: write it, so that its removal can be checked
			_, err := repo_module.SyncRepoBranches(ctx, repo.ID, doer.ID)
			require.NoError(t, err)
			exists, err := git_model.IsBranchExist(ctx, repo.ID, "refused-pr")
			require.NoError(t, err)
			require.True(t, exists)
			return util.ErrPermissionDenied
		})
		_, err := create("refused-pr", true)
		require.ErrorIs(t, err, util.ErrPermissionDenied)
		noBranch(t, repo, "refused-pr")
	})

	t.Run("created, then error", func(t *testing.T) {
		setSeam(t, issuebranch.NewPullRequestSeam, func(ctx context.Context, opts *pull_service.NewPullRequestOptions) error {
			require.NoError(t, pull_service.NewPullRequest(ctx, opts))
			return util.ErrPermissionDenied
		})
		pr, err := create("created-then-error", true)
		require.NoError(t, err)
		require.NotNil(t, pr.Issue)
		_, err = branchCommit(t, repo, "created-then-error")
		require.NoError(t, err)
		unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: pr.ID})
	})

	t.Run("moved tip", func(t *testing.T) {
		other, err := branchCommit(t, repo, "branch2")
		require.NoError(t, err)
		setSeam(t, issuebranch.NewPullRequestSeam, func(ctx context.Context, opts *pull_service.NewPullRequestOptions) error {
			require.NoError(t, git.UpdateRef(ctx, repo, "refs/heads/moved-tip", other))
			return util.ErrPermissionDenied
		})
		_, err = create("moved-tip", true)
		require.ErrorIs(t, err, util.ErrPermissionDenied)
		tip, err := branchCommit(t, repo, "moved-tip")
		require.NoError(t, err)
		assert.Equal(t, other, tip)
	})

	t.Run("client gone", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(ctx)
		setSeam(t, issuebranch.NewPullRequestSeam, func(context.Context, *pull_service.NewPullRequestOptions) error {
			cancel()
			return util.ErrPermissionDenied
		})
		_, err := issuebranch.Create(cancelled, doer, repo, issue, "client-gone", true)
		require.ErrorIs(t, err, util.ErrPermissionDenied)
		noBranch(t, repo, "client-gone")
	})

	t.Run("push lost the race", func(t *testing.T) {
		setSeam(t, issuebranch.CreateBranchSeam, func(context.Context, *user_model.User, *repo_model.Repository, *git.Repository, string, string) error {
			return &git.ErrPushOutOfDate{}
		})
		_, err := create("out-of-date", true)
		assert.True(t, git.IsErrPushOutOfDate(err), "%v", err)
	})

	t.Run("single template", func(t *testing.T) {
		_, err := files_service.ChangeRepoFiles(ctx, repo, doer, &files_service.ChangeRepoFilesOptions{
			OldBranch: repo.DefaultBranch, NewBranch: repo.DefaultBranch, Message: "add template",
			Files: []*files_service.ChangeRepoFile{{
				Operation: "create", TreePath: "PULL_REQUEST_TEMPLATE.md",
				ContentReader: strings.NewReader("Merge %{source_branch} into %{target_branch}\n"),
			}},
		})
		require.NoError(t, err)
		pr, err := create("templated", true)
		require.NoError(t, err)
		assert.Equal(t, "Merge templated into "+repo.DefaultBranch+"\n\nCloses #1", pr.Issue.Content)
	})
}

func TestCreateEmptyRepository(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	doer := user(t, 2)
	reload := func(repo *repo_model.Repository) *repo_model.Repository { return repository(t, repo.ID) }
	stillEmpty := func(t *testing.T, repo *repo_model.Repository) {
		assert.True(t, reload(repo).IsEmpty)
		_, err := branchCommit(t, repo, "main")
		assert.Error(t, err)
	}

	t.Run("empty repository", func(t *testing.T) {
		repo := emptyRepository(t, "empty-ok")
		issue := newIssue(t, repo, "first")
		pr, err := issuebranch.Create(ctx, doer, repo, issue, "1-first", true)
		require.NoError(t, err)
		assert.Equal(t, "main", pr.BaseBranch)
		assert.False(t, reload(repo).IsEmpty)
		out, _, err := gitcmd.NewCommand("log", "--format=%T %P|%s", "main").WithRepo(repo).RunStdString(ctx)
		require.NoError(t, err)
		// the SHA-1 empty tree, no parent
		assert.Equal(t, "4b825dc642cb6eb9a060e54bf8d69288fbee4904 |Initial commit\n", out)
	})

	t.Run("no default branch name", func(t *testing.T) { // as a repository generated without git content
		repo := emptyRepository(t, "empty-unnamed")
		repo.DefaultBranch = ""
		require.NoError(t, repo_model.UpdateRepositoryColsNoAutoTime(ctx, repo, "default_branch"))
		pr, err := issuebranch.Create(ctx, doer, reload(repo), newIssue(t, repo, "first"), "1-first", true)
		require.NoError(t, err)
		assert.Equal(t, setting.Repository.DefaultBranch, pr.BaseBranch)
		assert.Equal(t, setting.Repository.DefaultBranch, reload(repo).DefaultBranch)
	})

	t.Run("invalid name", func(t *testing.T) {
		repo := emptyRepository(t, "empty-invalid")
		_, err := issuebranch.Create(ctx, doer, repo, newIssue(t, repo, "first"), "a b", true)
		require.ErrorIs(t, err, issuebranch.ErrInvalidBranchName)
		stillEmpty(t, repo)
	})

	t.Run("name breaks a naming rule", func(t *testing.T) {
		repo := emptyRepository(t, "empty-rule")
		_, err := issuebranch.Create(ctx, doer, repo, newIssue(t, repo, "first"), strings.Repeat("a", 40), true)
		assert.True(t, slithub_refname.IsErrNameRule(err), "%v", err)
		stillEmpty(t, repo)
	})

	t.Run("seed refused", func(t *testing.T) {
		repo := emptyRepository(t, "empty-seed")
		setSeam(t, issuebranch.PushSeedSeam, func(*files_service.TemporaryUploadRepository, context.Context, *user_model.User, string, string, bool) error {
			return &git.ErrPushRejected{Message: "no"}
		})
		_, err := issuebranch.Create(ctx, doer, repo, newIssue(t, repo, "first"), "1-first", true)
		var rejected *git.ErrPushRejected
		require.ErrorAs(t, err, &rejected)
		stillEmpty(t, repo)
	})

	t.Run("refused name", func(t *testing.T) {
		repo := emptyRepository(t, "empty-refused")
		setSeam(t, issuebranch.CreateBranchSeam, func(context.Context, *user_model.User, *repo_model.Repository, *git.Repository, string, string) error {
			return &git.ErrPushRejected{Message: "no"}
		})
		_, err := issuebranch.Create(ctx, doer, repo, newIssue(t, repo, "first"), "1-first", true)
		var rejected *git.ErrPushRejected
		require.ErrorAs(t, err, &rejected)
		assert.False(t, reload(repo).IsEmpty)
		out, _, err := gitcmd.NewCommand("rev-list", "--count", "main").WithRepo(repo).RunStdString(ctx)
		require.NoError(t, err)
		assert.Equal(t, "1", strings.TrimSpace(out))
		noBranch(t, repo, "1-first")
		assert.Zero(t, prCount(t, repo.ID))
	})
}
