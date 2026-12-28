// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pullversion

import (
	"context"
	"errors"
	"go/parser"
	"go/token"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	pv_model "gitea.dev/models/slithub/pullversion"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixture is the open change request 3 of repo1 (base branch master) with a scratch git repository.
type fixture struct {
	pr     *issues_model.PullRequest
	dir    string
	master string
	tree   string
}

func (f *fixture) git(t *testing.T, args ...string) string {
	t.Helper()
	c := exec.Command("git", args...)
	c.Dir = f.dir
	c.Env = append(c.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := c.CombinedOutput()
	require.NoError(t, err, string(out))
	return strings.TrimSpace(string(out))
}

// commit makes a commit with the tree of master on top of parent.
func (f *fixture) commit(t *testing.T, parent, msg string) string {
	return f.git(t, "commit-tree", f.tree, "-p", parent, "-m", msg)
}

func (f *fixture) refs(t *testing.T) string {
	var kept []string
	for _, line := range strings.Split(f.git(t, "for-each-ref", "--format=%(refname) %(objectname)", "refs/pull/"), "\n") {
		if strings.Contains(line, "/version/") {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

func newFixture(t *testing.T) *fixture {
	unittest.PrepareTestEnv(t)
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	require.NoError(t, pr.LoadIssue(t.Context()))
	require.NoError(t, pr.LoadBaseRepo(t.Context()))
	require.NoError(t, pr.Issue.LoadRepo(t.Context()))
	pr.Issue.PullRequest = pr
	f := &fixture{pr: pr, dir: filepath.Join(setting.RepoRootPath, pr.BaseRepo.GitRepoLocation())}
	f.master = f.git(t, "rev-parse", "refs/heads/master")
	f.tree = f.git(t, "rev-parse", "refs/heads/master^{tree}")
	return f
}

func versions(t *testing.T, pr *issues_model.PullRequest) []*pv_model.Version {
	list, err := pv_model.List(t.Context(), pr.ID)
	require.NoError(t, err)
	return list
}

func heads(list []*pv_model.Version) []string {
	var out []string
	for _, v := range list {
		out = append(out, v.HeadSHA)
	}
	return out
}

func TestRecordNewHead(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	h1 := f.commit(t, f.master, "h1")
	h2 := f.commit(t, h1, "h2")
	require.NoError(t, Record(ctx, nil, f.pr, git.BranchPrefix+"master", f.master, h1))
	require.NoError(t, Record(ctx, nil, f.pr, h1, h1, h2))
	list := versions(t, f.pr)
	require.Len(t, list, 2)
	assert.Equal(t, []string{h1, h2}, heads(list))
	assert.Equal(t, f.master, list[1].MergeBaseSHA)
	prefix := "refs/pull/" + strconv.FormatInt(f.pr.Index, 10) + "/version/"
	assert.Equal(t, h1, f.git(t, "rev-parse", prefix+"1"))
	assert.Equal(t, h2, f.git(t, "rev-parse", prefix+"2"))
}

func TestRecordSamePair(t *testing.T) {
	f := newFixture(t)
	h1 := f.commit(t, f.master, "h1")
	require.NoError(t, Record(t.Context(), nil, f.pr, git.BranchPrefix+"master", f.master, h1))
	require.NoError(t, Record(t.Context(), nil, f.pr, git.BranchPrefix+"master", f.master, h1))
	assert.Len(t, versions(t, f.pr), 1)
}

func TestRecordTargetChange(t *testing.T) {
	f := newFixture(t)
	h1 := f.commit(t, f.master, "h1")
	h2 := f.commit(t, h1, "h2")
	require.NoError(t, Record(t.Context(), nil, f.pr, git.BranchPrefix+"master", f.master, h2))
	f.git(t, "update-ref", "refs/heads/stage", h1)
	f.pr.BaseBranch = "stage"
	require.NoError(t, Record(t.Context(), nil, f.pr, git.BranchPrefix+"stage", h1, h2))
	list := versions(t, f.pr)
	require.Len(t, list, 2)
	assert.Equal(t, []string{h2, h2}, heads(list))
	assert.Equal(t, []string{f.master, h1}, []string{list[0].MergeBaseSHA, list[1].MergeBaseSHA})
}

func TestRecordBackfill(t *testing.T) {
	f := newFixture(t)
	h1 := f.commit(t, f.master, "h1")
	h2 := f.commit(t, h1, "h2")
	// a request without versions and a carried previous head: the previous head becomes version 1
	require.NoError(t, Record(t.Context(), nil, f.pr, h1, h1, h2))
	assert.Equal(t, []string{h1, h2}, heads(versions(t, f.pr)))
	// the base branch ref is no previous head
	require.NoError(t, pv_model.DeleteByPull(t.Context(), f.pr.ID))
	require.NoError(t, Record(t.Context(), nil, f.pr, git.BranchPrefix+"master", f.master, h2))
	assert.Equal(t, []string{h2}, heads(versions(t, f.pr)))
}

func TestRecordCatchUp(t *testing.T) {
	f := newFixture(t)
	h1 := f.commit(t, f.master, "h1")
	h2 := f.commit(t, f.master, "h2")
	h3 := f.commit(t, h2, "h3")
	h4 := f.commit(t, h3, "h4")
	require.NoError(t, Record(t.Context(), nil, f.pr, git.BranchPrefix+"master", f.master, h1))
	// the head moved to h2 without a note; the push that follows carries h2 as its previous head
	require.NoError(t, Record(t.Context(), nil, f.pr, h2, h2, h3))
	assert.Equal(t, []string{h1, h2, h3}, heads(versions(t, f.pr)))
	// a previous head that is the latest head adds only the new head
	require.NoError(t, Record(t.Context(), nil, f.pr, h3, h3, h4))
	assert.Equal(t, []string{h1, h2, h3, h4}, heads(versions(t, f.pr)))
}

func TestRecordForcePush(t *testing.T) {
	f := newFixture(t)
	h1 := f.commit(t, f.master, "h1")
	h1b := f.commit(t, f.master, "h1b")
	require.NoError(t, Record(t.Context(), nil, f.pr, git.BranchPrefix+"master", f.master, h1))
	require.NoError(t, Record(t.Context(), nil, f.pr, h1, h1, h1b))
	assert.Equal(t, []string{h1, h1b}, heads(versions(t, f.pr)))
	prefix := "refs/pull/" + strconv.FormatInt(f.pr.Index, 10) + "/version/"
	assert.Equal(t, h1, f.git(t, "rev-parse", prefix+"1"), "the old head stays reachable through its ref")
}

func TestRecordInTransaction(t *testing.T) {
	f := newFixture(t)
	h1 := f.commit(t, f.master, "h1")
	bogus := *f.pr
	bogus.BaseRepo = &repo_model.Repository{OwnerName: "nobody", Name: "nothing"}

	// pr.MergeBase set: the row is written with it, no ref, no git command (the repository does not exist)
	bogus.MergeBase = "aaaa"
	require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error {
		return Record(ctx, nil, &bogus, git.BranchPrefix+"master", f.master, h1)
	}))
	list := versions(t, f.pr)
	require.Len(t, list, 1)
	assert.Equal(t, "aaaa", list[0].MergeBaseSHA)
	assert.Empty(t, f.refs(t), "no ref is written inside a transaction")

	// pr.MergeBase empty: git merge-base runs
	require.NoError(t, pv_model.DeleteByPull(t.Context(), f.pr.ID))
	f.pr.MergeBase = ""
	require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error {
		return Record(ctx, nil, f.pr, git.BranchPrefix+"master", f.master, h1)
	}))
	list = versions(t, f.pr)
	require.Len(t, list, 1)
	assert.Equal(t, f.master, list[0].MergeBaseSHA)

	// pr.MergeBase empty and git failing: no row, no error
	require.NoError(t, pv_model.DeleteByPull(t.Context(), f.pr.ID))
	bogus.MergeBase = ""
	require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error {
		return Record(ctx, nil, &bogus, git.BranchPrefix+"master", f.master, h1)
	}))
	assert.Empty(t, versions(t, f.pr))

	// a rollback leaves no row
	f.pr.MergeBase = "bbbb"
	boom := errors.New("boom")
	assert.ErrorIs(t, db.WithTx(t.Context(), func(ctx context.Context) error {
		if err := Record(ctx, nil, f.pr, git.BranchPrefix+"master", f.master, h1); err != nil {
			return err
		}
		return boom
	}), boom)
	assert.Empty(t, versions(t, f.pr))
}

func TestWriteRefs(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	h1 := f.commit(t, f.master, "h1")
	h2 := f.commit(t, h1, "h2")
	for _, h := range []string{h1, h2} {
		require.NoError(t, pv_model.Insert(ctx, &pv_model.Version{RepoID: f.pr.BaseRepoID, PullID: f.pr.ID, HeadSHA: h, MergeBaseSHA: f.master}))
	}
	require.NoError(t, db.WithTx(ctx, func(ctx context.Context) error { WriteRefs(ctx, f.pr); return nil }))
	assert.Empty(t, f.refs(t), "nothing inside a transaction")

	prefix := "refs/pull/" + strconv.FormatInt(f.pr.Index, 10) + "/version/"
	f.git(t, "update-ref", prefix+"1", h2) // a ref at another commit is rewritten
	WriteRefs(ctx, f.pr)
	assert.Equal(t, h1, f.git(t, "rev-parse", prefix+"1"))
	assert.Equal(t, h2, f.git(t, "rev-parse", prefix+"2"))
	before := f.refs(t)
	WriteRefs(ctx, f.pr)
	assert.Equal(t, before, f.refs(t), "a second call writes nothing")
}

func TestCompareRange(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	h1 := f.commit(t, f.master, "h1")
	h2 := f.commit(t, h1, "h2")
	require.NoError(t, Record(ctx, nil, f.pr, git.BranchPrefix+"master", f.master, h1))
	require.NoError(t, Record(ctx, nil, f.pr, h1, h1, h2))
	b, a, err := CompareRange(ctx, f.pr, 1, 2)
	require.NoError(t, err)
	assert.Equal(t, []string{h1, h2}, []string{b, a})
	b, a, err = CompareRange(ctx, f.pr, 2, 1)
	require.NoError(t, err)
	assert.Equal(t, []string{h2, h1}, []string{b, a})
	for _, n := range [][2]int{{0, 1}, {1, 0}, {1, 9}, {9, 1}} {
		_, _, err = CompareRange(ctx, f.pr, n[0], n[1])
		assert.ErrorIs(t, err, util.ErrNotExist, "%v", n)
	}
}

func TestSnapshotLinks(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	for i, mb := range []string{"mb1", "mb2"} {
		v := &pv_model.Version{RepoID: f.pr.BaseRepoID, PullID: f.pr.ID, HeadSHA: "headH", MergeBaseSHA: mb}
		require.NoError(t, pv_model.Insert(ctx, v))
		_, err := db.GetEngine(ctx).ID(v.ID).Cols("created_unix").Update(&pv_model.Version{CreatedUnix: timeutil.TimeStamp([]int64{100, 300}[i])})
		require.NoError(t, err)
	}
	link := func(mb string) string { return f.pr.Issue.Link() + "/files/" + mb + "..headH" }
	for _, c := range []struct {
		name   string
		commit string
		entry  int64
		review int64 // the review row time, never used
		want   string
	}{
		{"entry between the versions", "headH", 200, 200, link("mb1")},
		{"entry after both", "headH", 400, 400, link("mb2")},
		{"entry in the second of version 1", "headH", 100, 100, link("mb1")},
		{"entry before both: the lowest number", "headH", 50, 50, link("mb1")},
		{"pending review started early", "headH", 400, 50, link("mb2")},
		{"unrecorded commit", "other", 400, 400, ""},
	} {
		f.pr.Issue.Comments = []*issues_model.Comment{{Type: issues_model.CommentTypeReview, CreatedUnix: timeutil.TimeStamp(c.entry),
			Review: &issues_model.Review{ID: 77, CommitID: c.commit, CreatedUnix: timeutil.TimeStamp(c.review)}}}
		got, ok := SnapshotLinks(ctx, f.pr.Issue)[77]
		assert.Equal(t, c.want != "", ok, c.name)
		assert.Equal(t, c.want, got, c.name)
	}
}

func TestIsVersionRef(t *testing.T) {
	for ref, want := range map[string]bool{
		"refs/pull/1/version/2": true, "refs/pull/12/version/30": true,
		"refs/pull/1/head": false, "refs/pull/1/version/x": false, "refs/pull/1/version/2/x": false, "refs/heads/version/1": false,
	} {
		assert.Equal(t, want, IsVersionRef(git.RefName(ref)), ref)
	}
}

func TestDeletePull(t *testing.T) {
	f := newFixture(t)
	h1 := f.commit(t, f.master, "h1")
	require.NoError(t, Record(t.Context(), nil, f.pr, git.BranchPrefix+"master", f.master, h1))
	require.NotEmpty(t, f.refs(t))
	require.NoError(t, DeletePull(t.Context(), f.pr))
	assert.Empty(t, versions(t, f.pr))
	assert.Empty(t, f.refs(t))
}

// The package must not import services or routers packages (contract 4.1: no import cycle with its callers).
func TestImportsNoServices(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		require.NoError(t, err)
		for _, imp := range parsed.Imports {
			assert.NotContains(t, imp.Path.Value, "gitea.dev/services/", name)
			assert.NotContains(t, imp.Path.Value, "gitea.dev/routers/", name)
		}
	}
}
