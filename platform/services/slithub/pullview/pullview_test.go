// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pullview

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	perm_model "gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"
	pull_service "gitea.dev/services/pull"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMayReadPulls(t *testing.T) {
	var pulls, code access_model.Permission
	pulls.SetUnitsWithDefaultAccessMode([]*repo_model.RepoUnit{{Type: unit.TypePullRequests}}, perm_model.AccessModeRead)
	code.SetUnitsWithDefaultAccessMode([]*repo_model.RepoUnit{{Type: unit.TypeCode}}, perm_model.AccessModeRead)
	assert.True(t, MayReadPulls(pulls))
	assert.False(t, MayReadPulls(code))
}

func TestStatusOf(t *testing.T) {
	word := func(s *Status) string {
		if s == nil {
			return ""
		}
		return s.State
	}
	open := &issues_model.PullRequest{Status: issues_model.PullRequestStatusMergeable}
	assert.Equal(t, StateReady, word(statusOf(open, nil)))
	blocked := fmt.Errorf("wrap: %w", pull_service.ErrNotReadyToMerge)
	assert.Equal(t, StateBlocked, word(statusOf(open, blocked)))
	assert.Equal(t, "", word(statusOf(open, errors.New("db down"))))
	assert.Equal(t, StateConflict, word(statusOf(&issues_model.PullRequest{Status: issues_model.PullRequestStatusConflict}, nil)))
	assert.Equal(t, StateChecking, word(statusOf(&issues_model.PullRequest{Status: issues_model.PullRequestStatusChecking}, nil)))
}

// pathRepo opens a repository by absolute path.
type pathRepo string

func (p pathRepo) GitRepoManagedID() string { return "test:" + string(p) }
func (p pathRepo) GitRepoLocation() string  { return string(p) }
func (p pathRepo) LogString() string        { return string(p) }

// pullRepo is a bare repository with main commits m, x, y (each the child of the one before).
func pullRepo(t *testing.T) (repo pathRepo, run func(args ...string) string, m, x, y string) {
	t.Helper()
	dir := t.TempDir()
	run = func(args ...string) string {
		c := exec.Command("git", args...)
		c.Dir = dir
		c.Env = append(c.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		out, err := c.CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	run("init", "--bare", "-q", ".")
	tree := run("mktree", "--missing")
	m = run("commit-tree", tree, "-m", "m")
	x = run("commit-tree", tree, "-p", m, "-m", "x")
	y = run("commit-tree", tree, "-p", x, "-m", "y")
	return pathRepo(dir), run, m, x, y
}

func TestContaining(t *testing.T) {
	repo, run, m, x, y := pullRepo(t)
	run("update-ref", "refs/pull/1/head", x)
	run("update-ref", "refs/pull/2/head", y)
	run("update-ref", "refs/pull/2/version/1", y) // not a head ref: ignored
	mergeBases := map[int64]string{1: m, 2: x}
	var asked []int64
	mb := func(i int64) (string, bool) {
		asked = append(asked, i)
		s, ok := mergeBases[i]
		return s, ok
	}

	assert.Equal(t, []int64{1}, containing(t.Context(), repo, x, mb))
	assert.Equal(t, []int64{2}, containing(t.Context(), repo, y, mb))
	assert.Empty(t, containing(t.Context(), repo, m, mb)) // both merge bases reach m: the base holds it
	assert.NotContains(t, asked, int64(0))
}

func TestContainingCapsCandidates(t *testing.T) {
	repo, run, m, x, _ := pullRepo(t)
	for i := 1; i <= 25; i++ {
		run("update-ref", fmt.Sprintf("refs/pull/%d/head", i), x)
	}
	var asked []int64
	got := containing(t.Context(), repo, x, func(i int64) (string, bool) {
		asked = append(asked, i)
		return m, true
	})
	assert.Len(t, asked, maxCommitPullChecks)
	assert.Equal(t, int64(20), asked[len(asked)-1]) // numeric order: 2 sorts before 10, so the lowest numbers go first
	assert.Len(t, got, maxCommitPullChecks)
}

func TestCommitPullsNoPermissionRunsNothing(t *testing.T) {
	var code access_model.Permission
	code.SetUnitsWithDefaultAccessMode([]*repo_model.RepoUnit{{Type: unit.TypeCode}}, perm_model.AccessModeRead)
	var pulls access_model.Permission
	pulls.SetUnitsWithDefaultAccessMode([]*repo_model.RepoUnit{{Type: unit.TypePullRequests}}, perm_model.AccessModeRead)
	// a nil repository would panic if any git command or query ran
	assert.Nil(t, CommitPulls(t.Context(), code, nil, "abc1234", false))
	assert.Nil(t, CommitPulls(t.Context(), pulls, nil, "abc1234", true))
}

func TestContainingTimeout(t *testing.T) {
	repo, run, m, x, _ := pullRepo(t)
	run("update-ref", "refs/pull/1/head", x)
	mb := func(int64) (string, bool) { return m, true }
	assert.Equal(t, []int64{1}, containing(t.Context(), repo, x, mb), "control: the default timeout leaves the link")

	old := commitPullsTimeout
	commitPullsTimeout = time.Nanosecond
	t.Cleanup(func() { commitPullsTimeout = old })
	assert.Empty(t, containing(t.Context(), repo, x, mb), "a spent timeout shows no link")
}

func TestMergeStatusThreads(t *testing.T) { // W18-CR04b
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace(nil)
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	require.NoError(t, db.Insert(t.Context(), &issues_model.Comment{Type: issues_model.CommentTypeCode, IssueID: pr.IssueID, ReviewID: 90001, TreePath: "a", Line: 1}))
	s := MergeStatus(t.Context(), nil, pr)
	require.NotNil(t, s)
	assert.Equal(t, StateReady, s.State)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: 1, Key: registry.KeyMergeThreadsResolved, Value: true}})
	s = MergeStatus(t.Context(), nil, pr)
	require.NotNil(t, s)
	assert.Equal(t, StateBlocked, s.State)
}
