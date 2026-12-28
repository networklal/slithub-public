// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package convert

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	headTip       = "0abcb056019adb8336cf9db3ad9d9cf80cd4b141" // tip of repo11 branch2 (not in repo10)
	baseMasterSHA = "65f1bf27bc3bf70f64657658635e66094edbcb4d" // master of repo10 and repo11
)

// headFixture is change request 3 (base repo10, head fork repo11, head branch branch2); the pull ref of repo10 holds
// a commit that is not the head branch tip, so a head sha taken from the base repository shows where it came from.
type headFixture struct {
	t     *testing.T
	repo  *repo_model.Repository // base, 10
	fork  *repo_model.Repository // head, 11
	baseX string                 // refs/pull/1/head of repo10
}

func newHeadFixture(t *testing.T) *headFixture {
	require.NoError(t, unittest.PrepareTestDatabase())
	f := &headFixture{t: t,
		repo: unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 10}),
		fork: unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 11}),
	}
	git := func(args ...string) string {
		c := exec.Command("git", append([]string{"-C", filepath.Join(setting.RepoRootPath, gitrepo.RepoCodeGitRepoRelativePath(f.repo.OwnerName, f.repo.Name))}, args...)...)
		c.Env = append(c.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		out, err := c.CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	f.baseX = git("commit-tree", baseMasterSHA+"^{tree}", "-p", baseMasterSHA, "-m", "pull ref")
	require.NotEqual(t, headTip, f.baseX)
	git("update-ref", "refs/pull/1/head", f.baseX)
	t.Cleanup(func() { git("update-ref", "-d", "refs/pull/1/head") })

	was := f.fork.IsPrivate
	t.Cleanup(func() { f.setPrivate(was) })
	f.addBranchRow()
	return f
}

func (f *headFixture) setPrivate(v bool) {
	_, err := db.GetEngine(context.Background()).ID(11).Cols("is_private").Update(&repo_model.Repository{IsPrivate: v})
	require.NoError(f.t, err)
}

func (f *headFixture) addBranchRow() {
	require.NoError(f.t, db.Insert(context.Background(), &git_model.Branch{RepoID: 11, Name: "branch2", CommitID: headTip, CommitTime: timeutil.TimeStampNow()}))
	f.t.Cleanup(f.delBranchRow)
}

func (f *headFixture) delBranchRow() {
	_, err := db.GetEngine(context.Background()).Where("repo_id = ? AND name = ?", 11, "branch2").Delete(new(git_model.Branch))
	require.NoError(f.t, err)
}

func (f *headFixture) setPending(v bool) {
	ctx := context.Background() // also runs in t.Cleanup, after t.Context() is cancelled
	if v {
		require.NoError(f.t, db.Insert(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: 11, DeletedBy: 13, DeletedUnix: timeutil.TimeStampNow(), DueUnix: timeutil.TimeStampNow() + 1000}))
		f.t.Cleanup(func() { f.setPending(false) })
		return
	}
	require.NoError(f.t, slithub_repodeletion_model.Delete(ctx, 11))
}

// pr loads change request 3 afresh (the head repository is read with its current visibility).
func (f *headFixture) pr() *issues_model.PullRequest {
	pr := unittest.AssertExistsAndLoadBean(f.t, &issues_model.PullRequest{ID: 3})
	require.NoError(f.t, pr.LoadAttributes(f.t.Context()))
	require.NoError(f.t, pr.LoadIssue(f.t.Context()))
	require.NotEqual(f.t, pr.HeadRepoID, pr.BaseRepoID)
	pr.MergeBase = baseMasterSHA
	return pr
}

func (f *headFixture) user(id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(f.t, &user_model.User{ID: id})
}

func TestToAPIPullRequestUnreadableHead(t *testing.T) {
	f := newHeadFixture(t)
	ctx := t.Context()
	f.setPrivate(true)
	user2, user13 := f.user(2), f.user(13)

	// (i) a doer who does not read the head
	api := ToAPIPullRequest(ctx, f.pr(), user2)
	require.NotNil(t, api)
	assert.Nil(t, api.Head.Repository)
	assert.EqualValues(t, -1, api.Head.RepoID)
	assert.Equal(t, f.baseX, api.Head.Sha)
	assert.Equal(t, "branch2", api.Head.Ref)
	assert.NotNil(t, api.ChangedFiles)

	// (i-b) without the branch row the ref is the pull ref, the sha stays
	f.delBranchRow()
	api = ToAPIPullRequest(ctx, f.pr(), user2)
	require.NotNil(t, api)
	assert.Equal(t, "refs/pull/1/head", api.Head.Ref)
	assert.Equal(t, f.baseX, api.Head.Sha)
	f.addBranchRow()

	// (ii) control: the owner of the head gets the full head
	api = ToAPIPullRequest(ctx, f.pr(), user13)
	require.NotNil(t, api)
	assert.EqualValues(t, 11, api.Head.RepoID)
	assert.NotNil(t, api.Head.Repository)
	assert.Equal(t, headTip, api.Head.Sha)

	// (iii) the list converter
	list, err := ToAPIPullRequests(ctx, f.repo, issues_model.PullRequestList{f.pr()}, user2)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Nil(t, list[0].Head.Repository)
	assert.EqualValues(t, -1, list[0].Head.RepoID)
	list, err = ToAPIPullRequests(ctx, f.repo, issues_model.PullRequestList{f.pr()}, user13)
	require.NoError(t, err)
	assert.EqualValues(t, 11, list[0].Head.RepoID)
	assert.NotNil(t, list[0].Head.Repository)

	// (iv) a head pending deletion is hidden from its owner too; without the row it is shown (control)
	f.setPrivate(false)
	api = ToAPIPullRequest(ctx, f.pr(), user13)
	require.NotNil(t, api)
	assert.NotNil(t, api.Head.Repository)
	f.setPending(true)
	api = ToAPIPullRequest(ctx, f.pr(), user13)
	require.NotNil(t, api)
	assert.Nil(t, api.Head.Repository)
	f.setPending(false)

	// (v) a nil doer (Actions events) judges as an anonymous reader
	f.setPrivate(true)
	api = ToAPIPullRequest(ctx, f.pr(), nil)
	require.NotNil(t, api)
	assert.Nil(t, api.Head.Repository)
	f.setPrivate(false)
	api = ToAPIPullRequest(ctx, f.pr(), nil)
	require.NotNil(t, api)
	assert.NotNil(t, api.Head.Repository)
}

func TestPullRequestMinimalHiddenHead(t *testing.T) {
	f := newHeadFixture(t)
	ctx := t.Context()
	const sha = "0123456789abcdef"
	minimal := func(run *repo_model.Repository) *structs.PullRequestMinimal {
		m, err := toPullRequestMinimal(ctx, run, f.pr(), sha)
		require.NoError(t, err)
		return m
	}

	// (i) a private head shows the base repository, ref and sha unchanged
	f.setPrivate(true)
	m := minimal(f.repo)
	assert.EqualValues(t, 10, m.Head.Repo.ID)
	assert.Equal(t, f.repo.APIURL(ctx), m.Head.Repo.URL)
	assert.Equal(t, f.repo.Name, m.Head.Repo.Name)
	assert.Equal(t, "branch2", m.Head.Ref)
	assert.Equal(t, sha, m.Head.SHA)

	// (ii) control: a public head is shown
	f.setPrivate(false)
	m = minimal(f.repo)
	assert.EqualValues(t, 11, m.Head.Repo.ID)
	assert.Equal(t, f.fork.APIURL(ctx), m.Head.Repo.URL)
	assert.Equal(t, f.fork.Name, m.Head.Repo.Name)

	// (iii) a public head pending deletion shows the base repository
	f.setPending(true)
	assert.EqualValues(t, 10, minimal(f.repo).Head.Repo.ID)
	f.setPending(false)

	// (iv) the run's own repository is the head (push run in the fork): not judged
	f.setPrivate(true)
	assert.EqualValues(t, 11, minimal(f.fork).Head.Repo.ID)
}
