// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package reviewcomment

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	slithub_pullversion_model "gitea.dev/models/slithub/pullversion"
	slithub_reviewcomment_model "gitea.dev/models/slithub/reviewcomment"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/git/gitcmd"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func TestParseRange(t *testing.T) {
	for _, c := range []struct {
		line, start int64
		reply       bool
		want        int64
		err         error
	}{
		{line: 3},
		{line: 3, start: 3},
		{line: 5, start: 3, want: 3},
		{line: -5, start: 3, want: 3},
		{line: 3, start: 5, err: ErrRangeInvalid},
		{line: 201, start: 1, want: 1},
		{line: 202, start: 1, err: ErrRangeTooLong{Max: 201}},
		{line: 5, start: 3, reply: true, err: ErrRangeInvalid},
		{line: 0, start: 1, err: ErrRangeInvalid},
		{line: 3, start: -5, err: ErrRangeInvalid},
		{line: -3, start: -5, err: ErrRangeInvalid},
	} {
		got, err := ParseRange(c.line, c.start, c.reply)
		assert.Equal(t, c.want, got, "%+v", c)
		assert.Equal(t, c.err, err, "%+v", c)
	}
}

func TestMapRange(t *testing.T) {
	h := func(header ...string) []string { return header }
	for name, c := range map[string]struct {
		hunks      []string
		start, end int64
		want       int64
		ok         bool
	}{
		"insertion above":             {h("@@ -0,0 +1,2 @@"), 4, 6, 6, true},
		"deletion above":              {h("@@ -1,2 +0,0 @@"), 4, 6, 2, true},
		"change inside":               {h("@@ -5 +5 @@"), 4, 6, 0, false},
		"one line of a range deleted": {h("@@ -6 +5,0 @@"), 4, 6, 0, false},
		"insertion strictly inside":   {h("@@ -4,0 +5 @@"), 4, 6, 0, false},
		"insertion directly below":    {h("@@ -6,0 +7 @@"), 4, 6, 4, true},
		"insertion directly above":    {h("@@ -3,0 +4 @@"), 4, 6, 5, true},
		"two hunks above":             {h("@@ -1 +1,3 @@", "@@ -2,0 +5 @@"), 4, 6, 7, true},
		"no hunk":                     {nil, 4, 6, 4, true},
	} {
		start, end, ok, err := mapRange(strings.NewReader(strings.Join(c.hunks, "\n")), c.start, c.end)
		require.NoError(t, err)
		assert.Equal(t, c.ok, ok, name)
		if c.ok {
			assert.Equal(t, c.want, start, name)
			assert.Equal(t, c.want+c.end-c.start, end, name)
		}
	}
}

type env struct {
	t     *testing.T
	ctx   context.Context
	repo  *repo_model.Repository
	issue *issues_model.Issue
	pr    *issues_model.PullRequest
}

func lines(n int, edit ...func([]string) []string) string {
	l := make([]string, n)
	for i := range l {
		l[i] = fmt.Sprintf("line%d", i+1)
	}
	for _, e := range edit {
		l = e(l)
	}
	return strings.Join(l, "\n") + "\n"
}

func at(n int, text ...string) func([]string) []string { // insert before line n
	return func(l []string) []string { return slices.Insert(l, n-1, text...) }
}

func set(n int, text string) func([]string) []string {
	return func(l []string) []string { l[n-1] = text; return l }
}

// commit writes a commit holding exactly files and points ref at it.
func (e *env) commit(ref, parent string, files map[string]string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "commit %s\ncommitter t <t@example.com> 1700000000 +0000\ndata 1\nx\n", ref)
	if parent != "" {
		fmt.Fprintf(&b, "from %s\n", parent)
	}
	b.WriteString("deleteall\n")
	for path, content := range files {
		fmt.Fprintf(&b, "M 100644 inline %s\ndata %d\n%s\n", path, len(content), content)
	}
	require.NoError(e.t, gitcmd.NewCommand("fast-import", "--quiet", "--force").WithStdinBytes([]byte(b.String())).WithRepo(e.repo).Run(e.ctx))
	out, _, err := gitcmd.NewCommand("rev-parse").AddDynamicArguments(ref).WithRepo(e.repo).RunStdString(e.ctx)
	require.NoError(e.t, err)
	return strings.TrimSpace(out)
}

func (e *env) base(files map[string]string) string {
	sha := e.commit("refs/heads/rc-base", "", files)
	e.pr.BaseBranch, e.pr.MergeBase = "rc-base", sha
	require.NoError(e.t, e.pr.UpdateCols(e.ctx, "base_branch", "merge_base"))
	return sha
}

func (e *env) head(parent string, files map[string]string) string {
	return e.commit(e.pr.GetGitHeadRefName(), parent, files)
}

func newEnv(t *testing.T) *env {
	unittest.PrepareTestEnv(t)
	e := &env{t: t, ctx: t.Context()}
	var err error
	e.issue, err = issues_model.GetIssueByID(e.ctx, 3)
	require.NoError(t, err)
	require.NoError(t, e.issue.LoadPullRequest(e.ctx))
	require.NoError(t, e.issue.LoadRepo(e.ctx))
	e.pr, e.repo = e.issue.PullRequest, e.issue.Repo
	return e
}

func (e *env) comment(path string, line, review int64) *issues_model.Comment {
	c := &issues_model.Comment{
		Type: issues_model.CommentTypeCode, IssueID: e.issue.ID, PosterID: 1,
		TreePath: path, Line: line, ReviewID: review, CommitSHA: "keep",
	}
	require.NoError(e.t, db.Insert(e.ctx, c))
	return c
}

// anchored is a comment with a side row; root 0 makes it a thread root.
func (e *env) anchored(path string, line, start int64, root int64, anchor string) *issues_model.Comment {
	c := e.comment(path, line, 1)
	require.NoError(e.t, slithub_reviewcomment_model.Upsert(e.ctx, &slithub_reviewcomment_model.ReviewComment{
		CommentID: c.ID, RepoID: e.repo.ID, AnchorSHA: anchor, LineStart: uint64(start), RootID: root,
	}))
	return c
}

func (e *env) state(c *issues_model.Comment) (line, start int64, outdated bool) {
	got, err := issues_model.GetCommentByID(e.ctx, c.ID)
	require.NoError(e.t, err)
	assert.Equal(e.t, "keep", got.CommitSHA)
	row, err := slithub_reviewcomment_model.Get(e.ctx, c.ID)
	require.NoError(e.t, err)
	if row != nil {
		start = int64(row.LineStart)
	}
	return got.Line, start, got.Invalidated
}

func (e *env) want(c *issues_model.Comment, line, start int64, outdated bool, msg string) {
	e.t.Helper()
	l, s, o := e.state(c)
	assert.Equal(e.t, []any{line, start, outdated}, []any{l, s, o}, msg)
}

func (e *env) recheck(comments ...*issues_model.Comment) []*issues_model.Comment {
	// fresh copies, as the hook loads them
	fresh := make([]*issues_model.Comment, len(comments))
	for i, c := range comments {
		var err error
		fresh[i], err = issues_model.GetCommentByID(e.ctx, c.ID)
		require.NoError(e.t, err)
	}
	rest, err := RecheckThreads(e.ctx, fresh)
	require.NoError(e.t, err)
	return rest
}

func TestMapRangeLongLine(t *testing.T) {
	long := strings.Repeat("@@ -9 +9 @@", 2000) // longer than the read buffer, and no line start inside it
	start, end, ok, err := mapRange(strings.NewReader("diff --git a/a b/a\n@@ -1 +1,3 @@\n+"+long+"\n@@ -5 +7 @@"), 9, 9)
	require.NoError(t, err)
	assert.Equal(t, []any{int64(11), int64(11), true}, []any{start, end, ok})
	_, _, ok, err = mapRange(strings.NewReader("@@ -1 +1,3 @@\n+"+long+"\n@@ -5 +7 @@"), 5, 5)
	require.NoError(t, err)
	assert.False(t, ok, "the header after the long line is read")

	_, _, _, err = mapRange(io.MultiReader(strings.NewReader("@@ -9 +9 @@\n"), iotest.ErrReader(io.ErrClosedPipe)), 9, 9)
	assert.ErrorIs(t, err, io.ErrClosedPipe, "a read error wins over a lost range")
}

func TestRecheckThreads(t *testing.T) {
	t.Run("new side", func(t *testing.T) {
		e := newEnv(t)
		base := e.base(map[string]string{"a.txt": lines(20), "a1.txt": lines(5), "a[1].txt": lines(5)})
		h1 := e.head(base, map[string]string{"a.txt": lines(20, set(1, "one")), "a1.txt": lines(5), "a[1].txt": lines(5)})
		single := e.anchored("a.txt", 2, 0, 0, h1)
		root := e.anchored("a.txt", 8, 6, 0, h1)
		reply := e.anchored("a.txt", 8, 0, root.ID, h1)
		inner := e.anchored("a.txt", 12, 10, 0, h1)
		innerReply := e.anchored("a.txt", 12, 0, inner.ID, h1)
		inside := e.anchored("a.txt", 16, 14, 0, h1)
		insideReply := e.anchored("a.txt", 16, 0, inside.ID, h1)
		orphanA := e.anchored("a.txt", 19, 0, 999999, h1)
		orphanB := e.anchored("a.txt", 19, 0, 999999, h1)
		literal := e.anchored("a[1].txt", 3, 0, 0, h1)
		bare := e.comment("a.txt", 2, 1)
		bareReply := e.comment("a.txt", 2, 1)
		unanchored := e.anchored("a.txt", 3, 0, 0, "")
		e.head(h1, map[string]string{
			"a.txt":  lines(20, set(1, "one"), set(11, "eleven"), at(15, "in"), at(1, "top1", "top2")),
			"a1.txt": lines(5, at(1, "x", "y")), "a[1].txt": lines(5),
		})
		rest := e.recheck(reply, root, single, innerReply, inner, insideReply, inside, orphanB, orphanA, literal, bare, bareReply, unanchored)
		got := []int64{}
		for _, c := range rest {
			got = append(got, c.ID)
		}
		assert.ElementsMatch(t, []int64{bare.ID, bareReply.ID, unanchored.ID}, got)
		e.want(single, 4, 0, false, "moved")
		e.want(root, 10, 8, false, "range moved")
		e.want(reply, 10, 0, false, "reply follows")
		e.want(inner, 12, 10, true, "inner line changed")
		e.want(innerReply, 12, 0, true, "reply follows outdated")
		e.want(inside, 16, 14, true, "insertion inside")
		e.want(insideReply, 16, 0, true, "reply follows outdated")
		e.want(orphanA, 22, 0, false, "orphan")
		e.want(orphanB, 22, 0, false, "orphan")
		e.want(literal, 3, 0, false, "a[1].txt is a path")
		e.want(bare, 2, 0, false, "left to the upstream check")
	})

	t.Run("file comments", func(t *testing.T) {
		e := newEnv(t)
		base := e.base(map[string]string{"keep.txt": lines(3), "ren.txt": lines(30), "del.txt": lines(4)})
		h1 := e.head(base, map[string]string{"keep.txt": lines(3, set(1, "one")), "ren.txt": lines(30), "del.txt": lines(4, set(1, "d"))})
		kept := e.anchored("keep.txt", 0, 0, 0, h1)
		renamed := e.anchored("ren.txt", 0, 0, 0, h1)
		deleted := e.anchored("del.txt", 0, 0, 0, h1)
		nowhere := e.anchored("never.txt", 0, 0, 0, h1)
		e.pr.Flow = issues_model.PullRequestFlowAGit
		require.NoError(t, e.pr.UpdateCols(e.ctx, "flow"))
		e.head(h1, map[string]string{"keep.txt": lines(3, set(2, "two")), "new.txt": lines(30)})
		assert.Empty(t, e.recheck(kept, renamed, deleted, nowhere))
		e.want(kept, 0, 0, false, "exists")
		e.want(renamed, 0, 0, true, "renamed by a push")
		e.want(deleted, 0, 0, false, "the change request deletes it")
		e.want(nowhere, 0, 0, true, "gone from both")
	})

	t.Run("old side", func(t *testing.T) {
		e := newEnv(t)
		// other content than old.txt, so each rename pairs with its own file
		other := func(edit ...func([]string) []string) string {
			return strings.ReplaceAll(lines(30, edit...), "line", "other")
		}
		files := map[string]string{"a.txt": lines(10), "old.txt": lines(30), "old2.txt": other(), "push.txt": lines(30, set(1, "p"))}
		base := e.base(files)
		h1 := e.head(base, map[string]string{"a.txt": lines(10, set(10, "ten")), "new.txt": lines(30), "new2.txt": other(), "push.txt": lines(30, set(1, "p"), set(2, "q"))})
		moved := e.anchored("a.txt", -3, 0, 0, base)
		changed := e.anchored("a.txt", -5, 0, 0, base)
		renamed := e.anchored("new.txt", -3, 0, 0, base) // renamed by the change request
		renamedChanged := e.anchored("new2.txt", -5, 0, 0, base)
		pushed := e.anchored("push.txt", -3, 0, 0, base)
		base2 := e.commit("refs/heads/rc-base", base, map[string]string{
			"a.txt": lines(10, set(5, "five"), at(1, "top")), "old.txt": lines(30, at(1, "top")), "old2.txt": other(set(5, "five")), "push.txt": files["push.txt"],
		})
		e.head(h1+"\nmerge "+base2, map[string]string{
			"a.txt": lines(10, set(5, "five"), set(10, "ten"), at(1, "top")), "new.txt": lines(30, at(1, "top")), "new2.txt": other(set(5, "five")), "pushed.txt": lines(30, set(1, "p"), set(2, "q")),
		})
		assert.Empty(t, e.recheck(moved, changed, renamed, renamedChanged, pushed))
		e.want(renamedChanged, -5, 0, true, "line changed in a file the change request renames")
		e.want(moved, -4, 0, false, "base gained a line above")
		e.want(changed, -5, 0, true, "line changed on the base branch")
		e.want(renamed, -4, 0, false, "compared under the old name")
		e.want(pushed, -3, 0, true, "a push renamed the file")
	})

	t.Run("missing anchor and outdated root", func(t *testing.T) {
		e := newEnv(t)
		base := e.base(map[string]string{"a.txt": lines(10)})
		h1 := e.head(base, map[string]string{"a.txt": lines(10, set(10, "ten"))})
		gone := strings.Repeat("1", 40)
		lost := e.anchored("a.txt", 3, 0, 0, gone)
		lostReply := e.anchored("a.txt", 3, 0, lost.ID, gone)
		root := e.anchored("a.txt", 5, 0, 0, h1)
		root.Invalidated = true
		require.NoError(t, issues_model.UpdateCommentInvalidate(e.ctx, root))
		reply := e.anchored("a.txt", 5, 0, root.ID, h1)
		assert.Empty(t, e.recheck(lost, lostReply, reply)) // the hook passes live comments only
		e.want(lost, 3, 0, true, "anchor commit missing")
		e.want(lostReply, 3, 0, true, "the whole thread")
		e.want(reply, 5, 0, true, "live reply of an outdated root")
	})

	t.Run("anchor moved after the load", func(t *testing.T) {
		e := newEnv(t)
		base := e.base(map[string]string{"a.txt": lines(10)})
		h1 := e.head(base, map[string]string{"a.txt": lines(10, set(10, "ten"))})
		root := e.anchored("a.txt", 3, 0, 0, h1)
		reply := e.anchored("a.txt", 3, 0, root.ID, h1)
		stale, err := slithub_reviewcomment_model.ByComments(e.ctx, []int64{root.ID, reply.ID})
		require.NoError(t, err)
		h2 := e.head(h1, map[string]string{"a.txt": lines(10, set(10, "ten"), at(1, "a"))})
		assert.Empty(t, e.recheck(root, reply))
		h3 := e.head(h2, map[string]string{"a.txt": lines(10, set(10, "ten"), at(1, "b", "a"))})
		thread := []*issues_model.Comment{root, reply}
		requests := map[int64]*request{}
		require.ErrorIs(t, recheckThread(e.ctx, root.ID, thread, stale, requests), errMoved)
		rows, fresh, err := reload(e.ctx, thread, stale)
		require.NoError(t, err)
		require.NoError(t, recheckThread(e.ctx, root.ID, fresh, rows, requests))
		for _, r := range requests {
			r.close()
		}
		e.want(root, 5, 0, false, "mapped from the new anchor")
		e.want(reply, 5, 0, false, "root and reply on one line")
		row, err := slithub_reviewcomment_model.Get(e.ctx, root.ID)
		require.NoError(t, err)
		assert.Equal(t, h3, row.AnchorSHA)
	})
}

func (e *env) record(line, start int64, latest string) *issues_model.Comment {
	c := e.comment("a.txt", line, 1)
	ctx := e.ctx
	if start > 0 {
		ctx = WithStart(ctx, start)
	}
	Record(ctx, e.issue, c, latest)
	require.NotNil(e.t, c.Slithub)
	gotLine, _, outdated := e.state(c)
	assert.Equal(e.t, c.Line, gotLine, "struct follows the stored line")
	assert.Equal(e.t, c.Invalidated, outdated)
	return c
}

func TestRecordCatchUp(t *testing.T) {
	e := newEnv(t)
	base := e.base(map[string]string{"a.txt": lines(10)})
	h1 := e.head(base, map[string]string{"a.txt": lines(10, set(10, "ten")), "added.txt": "x\n"})

	// the version does not change: no mapping, also for the old side of a file that no merge base holds
	for _, latest := range []string{h1, ""} {
		c := e.comment("added.txt", -1, 1)
		Record(e.ctx, e.issue, c, latest)
		e.want(c, -1, 0, false, "same version")
	}

	h2 := e.head(h1, map[string]string{"a.txt": lines(10, set(10, "ten"), set(5, "five"), at(1, "top"))})

	moved := e.record(3, 2, h1)
	e.want(moved, 4, 3, false, "older commit, mapped to the head")
	assert.Equal(t, h2, moved.Slithub.AnchorSHA)
	e.want(e.record(5, 0, h1), 5, 0, true, "line changed since")
	unrelated := e.commit("refs/heads/rc-other", "", map[string]string{"b": "b\n"})
	e.want(e.record(3, 0, unrelated), 3, 0, true, "unrelated commit")
	e.want(e.record(3, 0, strings.Repeat("1", 40)), 3, 0, true, "unknown commit")
	e.want(e.record(3, 0, ""), 3, 0, false, "no commit named")

	// rebase: the previous head is no ancestor but is a recorded version
	require.NoError(t, slithub_pullversion_model.Insert(e.ctx, &slithub_pullversion_model.Version{RepoID: e.repo.ID, PullID: e.pr.ID, HeadSHA: h2, MergeBaseSHA: base}))
	base2 := e.base(map[string]string{"a.txt": lines(10, at(1, "base"))})
	e.head(base2, map[string]string{"a.txt": lines(10, set(10, "ten"), set(5, "five"), at(1, "top"), at(1, "base"))})
	e.want(e.record(4, 0, h2), 5, 0, false, "previous head after a rebase")
	e.want(e.record(-3, 0, h2), -4, 0, false, "old side, merge base gained a line above")
}

func TestRecordReply(t *testing.T) {
	e := newEnv(t)
	reply := func(path string, line, review int64) (*issues_model.Comment, *slithub_reviewcomment_model.ReviewComment) {
		c := e.comment(path, line, review)
		RecordReply(e.ctx, c)
		row, err := slithub_reviewcomment_model.Get(e.ctx, c.ID)
		require.NoError(t, err)
		return c, row
	}
	root := e.anchored("a.txt", 3, 2, 0, "abc")
	_, row := reply("a.txt", 3, 1)
	require.NotNil(t, row)
	assert.Equal(t, []any{root.ID, "abc", uint64(0)}, []any{row.RootID, row.AnchorSHA, row.LineStart})

	e.comment("bare.txt", 3, 1)
	_, row = reply("bare.txt", 3, 1)
	assert.Nil(t, row, "root without a row")
	e.anchored("un.txt", 3, 0, 0, "")
	_, row = reply("un.txt", 3, 1)
	assert.Nil(t, row, "root without an anchor")

	old := e.anchored("o.txt", 3, 0, 0, "abc")
	old.Invalidated = true
	require.NoError(t, issues_model.UpdateCommentInvalidate(e.ctx, old))
	live := e.anchored("o.txt", 3, 0, 0, "def")
	c := e.comment("o.txt", 3, 1)
	c.Invalidated = true
	require.NoError(t, issues_model.UpdateCommentInvalidate(e.ctx, c))
	RecordReply(e.ctx, c)
	assert.False(t, c.Invalidated)
	assert.Equal(t, live.ID, c.Slithub.RootID)

	e.anchored("gone.txt", 3, 0, 777777, "abc") // the candidate is a reply of a deleted root
	_, row = reply("gone.txt", 3, 1)
	require.NotNil(t, row)
	assert.EqualValues(t, 777777, row.RootID)

	e.anchored("f.txt", 4, 0, 0, "abc")
	file := e.anchored("f.txt", 0, 0, 0, "abc")
	_, row = reply("f.txt", 0, 1)
	require.NotNil(t, row)
	assert.Equal(t, file.ID, row.RootID, "line 0 is matched explicitly")

	other := e.comment("x.txt", 3, 1)
	other.IssueID = 2
	_, err := db.GetEngine(e.ctx).ID(other.ID).Cols("issue_id").Update(other)
	require.NoError(t, err)
	_, row = reply("x.txt", 3, 1)
	assert.Nil(t, row, "another change request")
}

func TestRecordFailure(t *testing.T) {
	e := newEnv(t)
	c := e.comment("a.txt", 3, 1)
	ctx, cancel := context.WithCancel(e.ctx)
	cancel()
	Record(ctx, e.issue, c, "")
	RecordReply(ctx, c)
	row, err := slithub_reviewcomment_model.Get(e.ctx, c.ID)
	require.NoError(t, err)
	assert.Nil(t, row)
	e.want(c, 3, 0, false, "unchanged")
}
