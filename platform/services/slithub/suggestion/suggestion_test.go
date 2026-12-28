// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package suggestion

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	slithub_reviewcomment_model "gitea.dev/models/slithub/reviewcomment"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	pull_service "gitea.dev/services/pull"
	files_service "gitea.dev/services/repository/files"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func TestParse(t *testing.T) {
	for name, c := range map[string]struct {
		content string
		want    []string
		ok      bool
	}{
		"backticks":          {"```suggestion\na\n```", []string{"a"}, true},
		"tildes":             {"~~~suggestion  \na\n~~~", []string{"a"}, true},
		"longer fence":       {"````suggestion\n```\nx\n```\n````", []string{"```", "x", "```"}, true},
		"first only":         {"```suggestion\na\n```\n\n```suggestion\nb\n```", []string{"a"}, true},
		"empty body":         {"```suggestion\n```", nil, true},
		"CRLF":               {"text\r\n```suggestion\r\na\r\n```\r\nmore", []string{"a"}, true},
		"five backticks":     {"`````suggestion\n```\n````\n`````", []string{"```", "````"}, true},
		"indented closing":   {"```suggestion\na\n   ```", []string{"a"}, true},
		"inside outer fence": {"````\n```suggestion\na\n```\n````", nil, false},
		"word only":          {"my suggestion\na", nil, false},
		"not closed":         {"```suggestion\na", nil, false},
	} {
		got, ok := Parse(c.content)
		assert.Equal(t, c.ok, ok, name)
		assert.Equal(t, c.want, got, name)
	}
}

func TestReplace(t *testing.T) {
	big := make([]string, 250)
	for i := range big {
		big[i] = fmt.Sprintf("l%d", i+1)
	}
	for name, c := range map[string]struct {
		content    string
		start, end int64
		repl       []string
		want       string
		ok         bool
	}{
		"one line":                    {"a\nb\nc\n", 2, 2, []string{"B"}, "a\nB\nc\n", true},
		"range":                       {"a\nb\nc\n", 1, 2, []string{"x", "y", "z"}, "x\ny\nz\nc\n", true},
		"delete":                      {"a\nb\nc\n", 2, 2, nil, "a\nc\n", true},
		"CRLF":                        {"a\r\nb\r\nc\r\n", 2, 2, []string{"x", "y"}, "a\r\nx\r\ny\r\nc\r\n", true},
		"last with final newline":     {"a\nb\n", 2, 2, []string{"B"}, "a\nB\n", true},
		"last without final newline":  {"a\nb", 2, 2, []string{"B"}, "a\nB", true},
		"delete last without newline": {"a\nb", 2, 2, nil, "a", true},
		"201 lines":                   {strings.Join(big, "\n") + "\n", 10, 210, []string{"one"}, strings.Join(append(append(append([]string{}, big[:9]...), "one"), big[210:]...), "\n") + "\n", true},
		"end past the last line":      {"a\nb\n", 2, 3, nil, "", false},
		"start 0":                     {"a\n", 0, 1, nil, "", false},
		"end below start":             {"a\nb\n", 2, 1, nil, "", false},
	} {
		got, ok := replace([]byte(c.content), c.start, c.end, c.repl)
		assert.Equal(t, c.ok, ok, name)
		assert.Equal(t, c.want, string(got), name)
	}
}

func TestIsSuggestion(t *testing.T) {
	make := func() (*issues_model.Comment, *slithub_reviewcomment_model.ReviewComment) {
		return &issues_model.Comment{
			Type: issues_model.CommentTypeCode, Line: 3, Content: "```suggestion\na\n```",
			Review: &issues_model.Review{Type: issues_model.ReviewTypeComment},
		}, &slithub_reviewcomment_model.ReviewComment{AnchorSHA: "a"}
	}
	c, row := make()
	assert.True(t, IsSuggestion(c, row))
	c.Invalidated = true
	assert.True(t, IsSuggestion(c, row), "outdated")
	assert.False(t, IsSuggestion(c, nil), "no row")
	for name, change := range map[string]func(*issues_model.Comment, *slithub_reviewcomment_model.ReviewComment){
		"reply":        func(_ *issues_model.Comment, r *slithub_reviewcomment_model.ReviewComment) { r.RootID = 1 },
		"old side":     func(c *issues_model.Comment, _ *slithub_reviewcomment_model.ReviewComment) { c.Line = -3 },
		"file comment": func(c *issues_model.Comment, _ *slithub_reviewcomment_model.ReviewComment) { c.Line = 0 },
		"pending":      func(c *issues_model.Comment, _ *slithub_reviewcomment_model.ReviewComment) { c.Review.Type = issues_model.ReviewTypePending },
		"no anchor":    func(_ *issues_model.Comment, r *slithub_reviewcomment_model.ReviewComment) { r.AnchorSHA = "" },
		"no fence":     func(c *issues_model.Comment, _ *slithub_reviewcomment_model.ReviewComment) { c.Content = "a" },
	} {
		c, row := make()
		change(c, row)
		assert.False(t, IsSuggestion(c, row), name)
	}
}

func TestApplyOrder(t *testing.T) {
	ok := state{issueID: 3, commentIssueID: 3, code: true, authorised: true, holds: true}
	for name, c := range map[string]struct {
		change func(*state)
		want   *Refusal
	}{
		"all met":                   {func(*state) {}, nil},
		"stale":                     {func(s *state) { s.stale = true }, refuseStale},
		"outdated without a fence":  {func(s *state) { s.stale, s.holds = true, false }, refuseNone},
		"rejected and outdated":     {func(s *state) { s.stale, s.rejected = true, true }, refuseRejected},
		"closed and rejected":       {func(s *state) { s.closed, s.rejected = true, true }, refuseClosed},
		"reader on outdated":        {func(s *state) { s.authorised, s.stale = false, true }, refuseApply},
		"other change request first": {func(s *state) {
			*s = state{issueID: 3, commentIssueID: 2, code: true}
		}, refuseNotFound},
		"pending": {func(s *state) { s.pending = true }, refuseNotFound},
	} {
		s := ok
		c.change(&s)
		assert.Equal(t, c.want, applyRefusal(s), name)
	}

	// the version of the text the page showed (A-414 item 10)
	comment := &issues_model.Comment{ContentVersion: 1}
	shown, other := 1, 2
	for name, c := range map[string]struct {
		version  *int
		rejected bool
		want     *Refusal
	}{
		"same version":                  {&shown, false, nil},
		"no version given":              {nil, false, nil},
		"another version":               {&other, false, refuseStale},
		"another version when rejected": {&other, true, refuseRejected},
	} {
		s := ok
		s.stale, s.rejected = isStale(comment, "a", "a", c.version), c.rejected
		assert.Equal(t, c.want, applyRefusal(s), name)
	}
}

// A long line is cut in the view and still replaced exactly (SEC-05).
func TestOldLinesCut(t *testing.T) {
	defer test.MockVariableValue(&setting.Git.MaxGitDiffLineCharacters, 4)()
	content := []byte("abcé-tail\r\nok\r\nabcd\r\n")
	assert.Equal(t, []string{"abc…", "ok", "abcd"}, oldLines(content), "a rune is not split")
	got, ok := replace(content, 1, 1, []string{"new"})
	require.True(t, ok)
	assert.Equal(t, "new\r\nok\r\nabcd\r\n", string(got), "the whole line is replaced, not the shown cut")
	_, old, _, ok := sliceLines(content, 1, 1)
	require.True(t, ok)
	assert.Equal(t, "abcé-tail\r\n", string(old))
}

// A viewer without the code unit gets no file content.
func TestViewsNeedCodeUnit(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx := t.Context()
	issue, err := issues_model.GetIssueByID(ctx, 3)
	require.NoError(t, err)
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	got, err := views(ctx, doer, issue, nil)
	require.NoError(t, err)
	assert.NotNil(t, got, "control: a reader of the code")
	got, err = views(ctx, nil, issue, nil)
	require.NoError(t, err)
	assert.NotNil(t, got, "signed out on a public repository")
	_, err = db.GetEngine(ctx).Where("repo_id = ? AND type = ?", issue.RepoID, unit.TypeCode).Delete(new(repo_model.RepoUnit))
	require.NoError(t, err)
	issue, err = issues_model.GetIssueByID(ctx, 3)
	require.NoError(t, err)
	got, err = views(ctx, doer, issue, nil)
	require.NoError(t, err)
	assert.Nil(t, got)
}

// A comment of another change request of the same repository is not reachable through this one (SEC-10).
func TestCommentOfAnotherRequest(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	issue, err := issues_model.GetIssueByID(ctx, 3)
	require.NoError(t, err)
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	other := &issues_model.Comment{Type: issues_model.CommentTypeCode, IssueID: 2, PosterID: 1, TreePath: "a", Line: 1}
	require.NoError(t, db.Insert(ctx, other))
	for _, err := range []error{
		Apply(ctx, doer, issue, other.ID, "", nil),
		Reject(ctx, doer, issue, other.ID),
		Reopen(ctx, doer, issue, other.ID),
	} {
		var refusal *Refusal
		require.ErrorAs(t, err, &refusal)
		assert.Equal(t, http.StatusNotFound, refusal.Status)
	}
}

func TestCommitRefusal(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want *Refusal
	}{
		"cannot commit":   {files_service.ErrUserCannotCommit{}, refuseBranch},
		"protected path":  {pull_service.ErrFilePathProtected{}, refuseBranch},
		"push rejected":   {&git.ErrPushRejected{}, refuseBranch},
		"archived":        {repo_model.ErrRepoIsArchived{}, refuseApply},
		"commit moved":    {files_service.ErrCommitIDDoesNotMatch{}, refuseStale},
		"blob moved":      {pull_service.ErrSHADoesNotMatch{}, refuseStale},
		"out of date":     {&git.ErrPushOutOfDate{}, refuseStale},
		"gone":            {fmt.Errorf("wrap: %w", git.ErrNotExist{}), refuseStale},
		"bad path":        {files_service.ErrFilePathInvalid{}, refuseNone},
		"bad name":        {files_service.ErrFilenameInvalid{}, refuseNone},
		"anything else":   {errors.New("x"), nil},
	} {
		assert.Equal(t, c.want, commitRefusal(c.err), name)
	}
}

func TestCanApply(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	writer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}) // owner of repo1
	reader := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	load := func() *issues_model.PullRequest {
		return unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	}
	assert.True(t, canWriteHead(ctx, load(), writer))
	assert.False(t, canWriteHead(ctx, load(), reader))
	assert.False(t, canWriteHead(ctx, load(), nil), "signed out")

	gone := load()
	gone.HeadRepoID = 999999
	assert.False(t, canWriteHead(ctx, gone, writer), "head repository deleted")

	change := func(edit func(*repo_model.Repository)) *issues_model.PullRequest {
		pr := load()
		require.NoError(t, pr.LoadHeadRepo(ctx))
		edit(pr.HeadRepo)
		return pr
	}
	assert.False(t, canWriteHead(ctx, change(func(r *repo_model.Repository) { r.IsArchived = true }), writer), "archived")
	assert.False(t, canWriteHead(ctx, change(func(r *repo_model.Repository) { r.IsMirror = true }), writer), "mirror")

	require.NoError(t, db.Insert(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: 1}))
	assert.False(t, canWriteHead(ctx, load(), writer), "pending deletion")
}

func TestCanApplyRequest(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	writer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	load := func() (*issues_model.Issue, *issues_model.PullRequest) {
		return unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 3}),
			unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	}
	issue, pr := load()
	writes := canWriteHead(ctx, pr, writer)
	assert.True(t, canApply(issue, pr, writes))
	assert.False(t, canApply(issue, pr, false), "no write right")
	issue.IsClosed = true
	assert.False(t, canApply(issue, pr, writes), "closed")
	issue, pr = load()
	pr.Flow = issues_model.PullRequestFlowAGit
	assert.False(t, canApply(issue, pr, writes), "AGit")

	// a fork: the maintainer of the base writes the head only when the request allows it
	maintainer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 12})
	_, err := db.GetEngine(ctx).ID(8).Cols("poster_id").Update(&issues_model.Issue{PosterID: 13})
	require.NoError(t, err)
	fork := func() *issues_model.PullRequest {
		return unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 3})
	}
	assert.False(t, canWriteHead(ctx, fork(), maintainer), "without maintainer edits")
	_, err = db.GetEngine(ctx).ID(3).Cols("allow_maintainer_edit").Update(&issues_model.PullRequest{AllowMaintainerEdit: true})
	require.NoError(t, err)
	assert.True(t, canWriteHead(ctx, fork(), maintainer), "with maintainer edits")
}
