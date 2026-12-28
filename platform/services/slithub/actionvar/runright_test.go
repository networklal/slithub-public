// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actionvar

import (
	branchrule_model "gitea.dev/models/slithub/branchrule"
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtures as TestProtectedAllowed: repository 1 belongs to user2; user4 holds no permission on it.
func TestCheckRefRun(t *testing.T) {
	prepareProtected(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	user4 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	branch := git.RefNameFromBranch("master")
	reset := func(mod func(*git_model.ProtectedBranch)) {
		_, err := db.GetEngine(t.Context()).Where("repo_id = ?", 1).Delete(new(git_model.ProtectedBranch))
		require.NoError(t, err)
		rule(t, 1, "master", mod)
	}
	denied := func(err error) {
		t.Helper()
		require.ErrorIs(t, err, util.ErrPermissionDenied)
		assert.Contains(t, err.Error(), "protected_ref_run")
		assert.Contains(t, err.Error(), "master")
	}

	t.Run("unprotected branch", func(t *testing.T) {
		assert.NoError(t, CheckRefRun(ctx, user4, repo, branch))
	})
	t.Run("push list", func(t *testing.T) {
		reset(func(pb *git_model.ProtectedBranch) {
			pb.EnableWhitelist, pb.WhitelistUserIDs, pb.EnableMergeWhitelist = true, []int64{user4.ID}, true
		})
		assert.NoError(t, CheckRefRun(ctx, user4, repo, branch))
	})
	t.Run("merge list", func(t *testing.T) {
		reset(func(pb *git_model.ProtectedBranch) {
			pb.EnableWhitelist, pb.EnableMergeWhitelist, pb.MergeWhitelistUserIDs = true, true, []int64{user4.ID}
		})
		assert.NoError(t, CheckRefRun(ctx, user4, repo, branch))
	})
	t.Run("neither list", func(t *testing.T) {
		reset(func(pb *git_model.ProtectedBranch) { pb.EnableWhitelist, pb.EnableMergeWhitelist = true, true })
		denied(CheckRefRun(ctx, user4, repo, branch))
	})
	t.Run("a repository admin outside the lists is refused", func(t *testing.T) {
		reset(func(pb *git_model.ProtectedBranch) {
			pb.EnableWhitelist, pb.WhitelistUserIDs, pb.EnableMergeWhitelist = true, []int64{user4.ID}, true
		})
		denied(CheckRefRun(ctx, user2, repo, branch))
	})
	t.Run("merge list off: a code writer may, others may not", func(t *testing.T) {
		reset(nil)
		assert.NoError(t, CheckRefRun(ctx, user2, repo, branch))
		denied(CheckRefRun(ctx, user4, repo, branch))
	})
	t.Run("the actions bot is refused on a protected branch", func(t *testing.T) {
		reset(nil)
		denied(CheckRefRun(ctx, user_model.NewActionsUser(), repo, branch))
	})
	t.Run("the untouched default rule gates nothing until it is adopted", func(t *testing.T) {
		reset(nil)
		def := unittest.AssertExistsAndLoadBean(t, &git_model.ProtectedBranch{RepoID: 1, RuleName: "master"})
		require.NoError(t, branchrule_model.InsertDefault(ctx, 1, def.ID))
		assert.NoError(t, CheckRefRun(ctx, user_model.NewActionsUser(), repo, branch))
		assert.NoError(t, CheckRefRun(ctx, user4, repo, branch))
		require.NoError(t, branchrule_model.DeleteDefaultByRule(ctx, def.ID))
		denied(CheckRefRun(ctx, user_model.NewActionsUser(), repo, branch))
	})
	t.Run("a nil doer is refused on every ref", func(t *testing.T) {
		reset(nil)
		denied(CheckRefRun(ctx, nil, repo, branch))
		require.ErrorIs(t, CheckRefRun(ctx, nil, repo, git.RefNameFromBranch("feature")), util.ErrPermissionDenied)
	})
	t.Run("a read error returns the error", func(t *testing.T) {
		reset(nil)
		err := CheckRefRun(ctx, &user_model.User{ID: 99999}, repo, branch)
		require.Error(t, err)
		assert.NotErrorIs(t, err, util.ErrPermissionDenied)
	})
	t.Run("a change request ref is not gated", func(t *testing.T) {
		reset(func(pb *git_model.ProtectedBranch) { pb.EnableWhitelist, pb.EnableMergeWhitelist = true, true })
		assert.NoError(t, CheckRefRun(ctx, user4, repo, git.RefName("refs/pull/2/head")))
	})
	t.Run("tags", func(t *testing.T) {
		assert.NoError(t, CheckRefRun(ctx, user4, repo, git.RefNameFromTag("v1")), "no rule")
		require.NoError(t, git_model.InsertProtectedTag(ctx, &git_model.ProtectedTag{RepoID: 1, NamePattern: "v*", AllowlistUserIDs: []int64{user2.ID}}))
		assert.NoError(t, CheckRefRun(ctx, user2, repo, git.RefNameFromTag("v1")), "allowed")
		err := CheckRefRun(ctx, user4, repo, git.RefNameFromTag("v1"))
		require.ErrorIs(t, err, util.ErrPermissionDenied)
		assert.Contains(t, err.Error(), "protected_ref_run")
		assert.NoError(t, CheckRefRun(ctx, user4, repo, git.RefNameFromTag("x1")), "a tag outside the rule")
	})
}
