// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pullaction

import (
	"context"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility"
	slithub_tokenscope "gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	slithub_auditmeta "gitea.dev/modules/slithub/auditmeta"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/web/middleware"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsRebaseCommand(t *testing.T) {
	for _, body := range []string{"/rebase", " /rebase\n"} {
		assert.True(t, IsRebaseCommand(body), "%q", body)
	}
	for _, body := range []string{"/rebase now", "/Rebase", "please /rebase", "> /rebase", ""} {
		assert.False(t, IsRebaseCommand(body), "%q", body)
	}
}

func TestCommandAllowed(t *testing.T) {
	assert.False(t, CommandAllowed(t.Context()), "no request store")
	ctx := reqctx.NewRequestContextForTest(t)
	assert.True(t, CommandAllowed(ctx), "no token")
	for scope, want := range map[auth_model.AccessTokenScope]bool{
		auth_model.AccessTokenScopeWriteIssue:      false,
		auth_model.AccessTokenScopeWriteRepository: true,
		auth_model.AccessTokenScopeAll:             true,
		"not-a-scope":                              false,
	} {
		ctx.GetData()["ApiTokenScope"] = scope
		assert.Equal(t, want, CommandAllowed(ctx), "%q", scope)
	}
}

// a code comment reaches the notifier too and is not a command
func TestRebaseCommandCommentType(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	calls := 0
	defer func(old func(context.Context, *issues_model.PullRequest, *user_model.User, string, bool) error) {
		updateBranch = old
	}(updateBranch)
	updateBranch = func(_ context.Context, _ *issues_model.PullRequest, _ *user_model.User, _ string, rebase bool) error {
		assert.True(t, rebase)
		calls++
		return nil
	}
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	pulls, err := repo.GetUnit(t.Context(), unit.TypePullRequests)
	require.NoError(t, err)
	pulls.PullRequestsConfig().AllowRebaseUpdate = true
	require.NoError(t, repo_model.UpdateRepoUnitConfig(t.Context(), pulls))

	ctx := reqctx.NewRequestContextForTest(t)
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 3})
	run := func(kind issues_model.CommentType) {
		new(notifier).CreateIssueComment(ctx, doer, repo, issue, &issues_model.Comment{Type: kind, Content: "/rebase"}, nil)
	}
	run(issues_model.CommentTypeCode)
	assert.Zero(t, calls)
	run(issues_model.CommentTypeComment)
	assert.Equal(t, 1, calls)
}

// the token limits of the request apply to the head repository that /rebase rewrites (SEC-09)
func TestRebaseCommandHeadRepository(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	calls := 0
	defer func(old func(context.Context, *issues_model.PullRequest, *user_model.User, string, bool) error) {
		updateBranch = old
	}(updateBranch)
	updateBranch = func(context.Context, *issues_model.PullRequest, *user_model.User, string, bool) error {
		calls++
		return nil
	}
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	pulls, err := repo.GetUnit(t.Context(), unit.TypePullRequests)
	require.NoError(t, err)
	pulls.PullRequestsConfig().AllowRebaseUpdate = true
	require.NoError(t, repo_model.UpdateRepoUnitConfig(t.Context(), pulls))
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})

	// run posts /rebase on request 2 (head and base are repo1 of user2) with the token and returns the rebase count
	run := func(scope auth_model.AccessTokenScope, credential string) int {
		calls = 0
		ctx := reqctx.NewRequestContextForTest(t)
		ctx.GetData()["ApiTokenScope"] = scope
		ctx.GetData()[middleware.ContextDataKeyAuthCredential] = credential
		issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 3})
		runRebaseCommand(ctx, doer, issue, &issues_model.Comment{Type: issues_model.CommentTypeComment, Content: "/rebase"})
		return calls
	}
	set := func(id int64, column string, bean any) {
		_, err := db.GetEngine(t.Context()).ID(id).Cols(column).NoAutoCondition().Update(bean)
		require.NoError(t, err)
	}
	const write, publicOnly = auth_model.AccessTokenScopeWriteRepository, auth_model.AccessTokenScope("public-only,write:repository")

	assert.Equal(t, 1, run(publicOnly, ""), "public head")
	set(1, "is_private", &repo_model.Repository{IsPrivate: true})
	assert.Zero(t, run(publicOnly, ""), "private head")
	assert.Equal(t, 1, run(write, ""), "private head, token without the limit")
	set(1, "is_private", &repo_model.Repository{IsPrivate: false})
	set(2, "visibility", &user_model.User{Visibility: structs.VisibleTypeLimited})
	assert.Zero(t, run(publicOnly, ""), "hidden owner")
	assert.Equal(t, 1, run(write, ""), "hidden owner, token without the limit")
	set(2, "visibility", &user_model.User{Visibility: structs.VisibleTypePublic})

	require.NoError(t, slithub_repovisibility_model.SetInternal(t.Context(), 1, true))
	assert.Zero(t, run(publicOnly, ""), "internal head")
	assert.Equal(t, 1, run(write, ""), "internal head, token without the limit")
	require.NoError(t, slithub_repovisibility_model.SetInternal(t.Context(), 1, false))

	// the gates of the update button hold for the command too (BR-REPO-01-041)
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 1, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))
	assert.Zero(t, run(write, ""), "head pending deletion")
	require.NoError(t, slithub_repodeletion_model.Delete(t.Context(), 1))

	restriction := &slithub_tokenscope.Restriction{TokenID: 3, OwnerID: 2, RepoIDs: []int64{2}}
	require.NoError(t, slithub_tokenscope.SaveRestriction(t.Context(), restriction))
	assert.Zero(t, run(write, "access-token:3"), "token restricted to another repository")
	restriction.RepoIDs = []int64{1}
	require.NoError(t, slithub_tokenscope.SaveRestriction(t.Context(), restriction))
	assert.Equal(t, 1, run(write, "access-token:3"), "token restricted to the head repository")

	// a delegated request runs no command, whatever its token (BR-GOV-02-008, SEC-S40a)
	ctx := reqctx.NewRequestContextForTest(t)
	ctx.GetData()["ApiTokenScope"] = write
	calls = 0
	post := func() {
		issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 3})
		runRebaseCommand(ctx, doer, issue, &issues_model.Comment{Type: issues_model.CommentTypeComment, Content: "/rebase"})
	}
	ctx.GetData()[slithub_auditmeta.DataKeyDelegate] = slithub_auditmeta.Delegate{ID: 4, MemberID: doer.ID}
	post()
	assert.Zero(t, calls, "delegated request")
	delete(ctx.GetData(), slithub_auditmeta.DataKeyDelegate)
	post()
	assert.Equal(t, 1, calls, "the same request without delegation")

	// the head repository is gone: no panic, no rebase
	_, err = db.GetEngine(t.Context()).Exec("UPDATE pull_request SET head_repo_id = ? WHERE id = ?", 999999, 2)
	require.NoError(t, err)
	assert.Zero(t, run(write, ""), "missing head repository")
}

func TestWholeChange(t *testing.T) {
	unittest.PrepareTestEnv(t)
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	require.NoError(t, pr.LoadBaseRepo(t.Context()))
	dir := filepath.Join(setting.RepoRootPath, pr.BaseRepo.GitRepoLocation())
	git := func(stdin string, args ...string) string {
		c := exec.Command("git", args...)
		c.Dir = dir
		c.Stdin = strings.NewReader(stdin)
		c.Env = append(c.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		out, err := c.CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	// commit makes a commit whose files are "name=content"
	commit := func(files []string, parents ...string) string {
		var tree strings.Builder
		for _, f := range slices.Sorted(slices.Values(files)) {
			name, content, _ := strings.Cut(f, "=")
			tree.WriteString("100644 blob " + git(content, "hash-object", "-w", "--stdin") + "\t" + name + "\n")
		}
		args := []string{"commit-tree", git(tree.String(), "mktree"), "-m", "c"}
		for _, p := range parents {
			args = append(args, "-p", p)
		}
		return git("", args...)
	}
	whole := func(head, merged string) bool {
		git("", "update-ref", pr.GetGitHeadRefName(), head)
		pr.MergedCommitID = merged
		ok, err := WholeChange(t.Context(), pr)
		require.NoError(t, err)
		return ok
	}

	base := commit(nil)
	pr.MergeBase = base
	one := commit([]string{"a=1"}, base)
	two := commit([]string{"a=1", "b=2"}, one)

	assert.True(t, whole(two, commit([]string{"a=1", "b=2"}, base, two)), "merge commit")
	assert.True(t, whole(two, commit([]string{"a=1", "b=2"}, base)), "squash of two commits")
	assert.True(t, whole(one, one), "fast-forward of one commit")
	assert.False(t, whole(two, commit([]string{"a=1", "b=2"}, commit([]string{"a=1"}, base))), "rebase of two commits")
	assert.False(t, whole(two, two), "fast-forward of two commits")
	side := commit([]string{"b=2"}, base)
	joined := commit([]string{"a=1", "b=2"}, one, side)
	assert.False(t, whole(joined, joined), "fast-forward of a head that is a merge")

	assert.False(t, whole(two, commit([]string{"a=1"}, base)), "a path less")
	assert.False(t, whole(two, commit([]string{"a=1", "b=2", "c=3"}, base)), "a path more")
	target := commit([]string{"a=0"}, base)
	assert.False(t, whole(two, commit([]string{"a=1", "b=2"}, target)), "another old content")

	// a deleted target branch gives no revert link
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	perm, err := access_model.GetDoerRepoPermission(t.Context(), pr.BaseRepo, doer)
	require.NoError(t, err)
	require.True(t, whole(two, commit([]string{"a=1", "b=2"}, base, two)))
	pr.HasMerged = true
	assert.NotEmpty(t, RevertLink(t.Context(), doer, perm, pr))
	pr.BaseBranch = "gone"
	assert.Empty(t, RevertLink(t.Context(), doer, perm, pr))
}
