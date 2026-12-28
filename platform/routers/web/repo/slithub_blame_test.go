// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo

import (
	"html/template"
	"testing"
	"time"

	"gitea.dev/models/gituser"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/test"
	"gitea.dev/services/contexttest"
	slithub_history "gitea.dev/services/slithub/history"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slithub: BR-REPO-02-010
func TestRenderBlameFillsEveryRow(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx, _ := contexttest.MockContext(t, "/", contexttest.MockContextOption{Render: templates.PageRenderer()})
	contexttest.LoadRepo(t, ctx, 1)
	contexttest.LoadGitRepo(t, ctx)
	defer ctx.Repo.GitRepo.Close()
	ctx.Repo.TreePath = "b.txt"

	mk := func(msg string) *gituser.UserCommit {
		sig := &git.Signature{Name: "Ann", Email: "ann@example.com", When: time.Unix(1600000000, 0)}
		return &gituser.UserCommit{GitCommit: &git.Commit{Author: sig, Committer: sig, CommitMessage: git.CommitMessage{MessageRaw: msg}}}
	}
	parts := []*git.BlamePart{
		{Sha: "aaaa", Lines: []string{"l1", "l2", "l3"}, PreviousSha: "pppp", PreviousPath: "b.txt"},
		{Sha: "bbbb", Lines: []string{"l4", "l5"}},
	}
	renderBlame(ctx, parts, map[string]*gituser.UserCommit{"aaaa": mk("first"), "bbbb": mk("second")})

	rows := ctx.Data["BlameRows"].([]*blameRow)
	require.Len(t, rows, 5)
	for i, r := range rows {
		assert.NotEmpty(t, r.CommitURL, "row %d", i)
		assert.NotEmpty(t, r.CommitMessage, "row %d", i)
		assert.NotNil(t, r.AvatarStackData, "row %d", i)
		assert.Equal(t, i == 0 || i == 3, r.SlithubBlockStart, "row %d", i)
	}
	assert.Equal(t, "pppp", rows[2].PreviousSha)
	assert.Contains(t, rows[4].CommitURL, "/commit/bbbb")
}

// TestBlameBlockRenderedOnce (BR-REPO-02-010, X18b Y-3): the avatar stack and the subject of a block are rendered once
// per block and copied to the block's other rows; the title is the subject. The page refusal above the line cap is
// proved by the acceptance test (the cap is a constant).
// slithub: BR-REPO-02-010
func TestBlameBlockRenderedOnce(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx, _ := contexttest.MockContext(t, "/", contexttest.MockContextOption{Render: templates.PageRenderer()})
	contexttest.LoadRepo(t, ctx, 1)
	contexttest.LoadGitRepo(t, ctx)
	defer ctx.Repo.GitRepo.Close()
	ctx.Repo.TreePath = "b.txt"

	calls := 0
	inner := slithub_history.RenderBlock
	t.Cleanup(test.MockVariableValue(&slithub_history.RenderBlock, func(ru *templates.RenderUtils, avatar *gituser.AvatarStackData, msg, commitURL string, repo *repo_model.Repository) (template.HTML, template.HTML, string) {
		calls++
		return inner(ru, avatar, msg, commitURL, repo)
	}))

	mk := func(msg string) *gituser.UserCommit {
		sig := &git.Signature{Name: "Ann", Email: "ann@example.com", When: time.Unix(1600000000, 0)}
		return &gituser.UserCommit{GitCommit: &git.Commit{Author: sig, Committer: sig, CommitMessage: git.CommitMessage{MessageRaw: msg}}}
	}
	parts := []*git.BlamePart{
		{Sha: "aaaa", Lines: []string{"l1", "l2", "l3"}},
		{Sha: "bbbb", Lines: []string{"l4", "l5"}},
	}
	renderBlame(ctx, parts, map[string]*gituser.UserCommit{"aaaa": mk("first subject\n\nbody"), "bbbb": mk("second")})

	rows := ctx.Data["BlameRows"].([]*blameRow)
	require.Len(t, rows, 5)
	starts := 0
	for _, r := range rows {
		if r.SlithubBlockStart {
			starts++
		}
	}
	require.Greater(t, len(rows), starts, "a block of two or more rows")
	assert.Equal(t, starts, calls)
	for i := 1; i < 3; i++ { // the rows of the first block carry the first row's output
		assert.Equal(t, "first subject", rows[i].SlithubTitle)
		assert.Equal(t, rows[0].SlithubAvatarHTML, rows[i].SlithubAvatarHTML)
		assert.Equal(t, rows[0].SlithubSubjectHTML, rows[i].SlithubSubjectHTML)
	}
	assert.NotEmpty(t, rows[0].SlithubAvatarHTML)
	assert.NotEmpty(t, rows[0].SlithubSubjectHTML)
	assert.Equal(t, "second", rows[4].SlithubTitle)
	assert.NotEqual(t, rows[0].SlithubSubjectHTML, rows[3].SlithubSubjectHTML)
}

// TestBlameSubjectLeadingBlank (X18b L1): a message that starts with blank lines still has its first text line as
// subject and title (the base template trims before it cuts).
// slithub: BR-REPO-02-010
func TestBlameSubjectLeadingBlank(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx, _ := contexttest.MockContext(t, "/", contexttest.MockContextOption{Render: templates.PageRenderer()})
	contexttest.LoadRepo(t, ctx, 1)
	contexttest.LoadGitRepo(t, ctx)
	defer ctx.Repo.GitRepo.Close()
	ctx.Repo.TreePath = "b.txt"
	sig := &git.Signature{Name: "Ann", Email: "ann@example.com", When: time.Unix(1600000000, 0)}
	uc := &gituser.UserCommit{GitCommit: &git.Commit{Author: sig, Committer: sig, CommitMessage: git.CommitMessage{MessageRaw: "\n\nsubject line\nbody"}}}
	renderBlame(ctx, []*git.BlamePart{{Sha: "aaaa", Lines: []string{"l1"}}}, map[string]*gituser.UserCommit{"aaaa": uc})
	rows := ctx.Data["BlameRows"].([]*blameRow)
	require.Len(t, rows, 1)
	assert.Equal(t, "subject line", rows[0].SlithubTitle)
	assert.Contains(t, string(rows[0].SlithubSubjectHTML), "subject line")
}
