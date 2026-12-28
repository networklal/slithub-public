// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migimport

import (
	"context"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
	slithub_role "gitea.dev/services/slithub/role"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGithubProtectionMapping(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}) // owner of org3
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	events := func(action audit_model.Action) int {
		n, err := db.GetEngine(ctx).Where("action = ?", action).Count(new(audit_model.Event))
		require.NoError(t, err)
		return int(n)
	}
	rule := func(name string) *git_model.ProtectedBranch {
		r, err := git_model.GetProtectedBranchRuleByName(ctx, repo.ID, name)
		require.NoError(t, err)
		require.NotNil(t, r, name)
		return r
	}
	sources := []SourceProtection{
		{Branch: "main", Reviews: true, Approvals: 2, DismissStale: true, CodeOwners: true, Checks: true, UpToDate: true, Contexts: []string{"ci/{a}"}, Signatures: true, BindAdmins: true},
		{Branch: "no-checks", Checks: true, UpToDate: true},
		{Branch: "open{1}", ForcePush: true},
		{Branch: "team", Restricted: true, UserIDs: []int64{2}},
		{Branch: "locked", Locked: true, Restricted: true, UserIDs: []int64{2}},
		{Branch: "hidden", Unreadable: true},
	}
	both := func() {
		require.NoError(t, ImportProtection(ctx, doer, repo, sources))
		require.NoError(t, ImportProtectionUsers(ctx, doer, repo, sources))
	}
	require.NoError(t, ImportProtection(ctx, doer, repo, sources))
	assert.Empty(t, rule("team").WhitelistUserIDs, "the first step writes empty lists")
	assert.Equal(t, 6, events(audit_model.RepositoryBranchProtectionAdd))
	assert.Zero(t, events(audit_model.RepositoryBranchProtectionUpdate))
	require.NoError(t, ImportProtectionUsers(ctx, doer, repo, sources))
	assert.Equal(t, 1, events(audit_model.RepositoryBranchProtectionUpdate))

	main := rule("main")
	assert.False(t, main.CanPush)
	assert.EqualValues(t, 2, main.RequiredApprovals)
	assert.True(t, main.DismissStaleApprovals && main.BlockOnCodeownerReviews && main.BlockOnRejectedReviews && main.EnableStatusCheck &&
		main.BlockOnOutdatedBranch && main.RequireSignedCommits && main.BlockAdminMergeOverride)
	assert.Equal(t, []string{`ci/\{a\}`}, main.StatusCheckContexts)
	checks := rule("no-checks")
	assert.False(t, checks.CanPush || checks.EnableStatusCheck)
	assert.True(t, checks.BlockOnOutdatedBranch)
	open := rule(`open\{1\}`)
	assert.True(t, open.CanPush && open.CanForcePush)
	assert.False(t, open.EnableWhitelist)
	team := rule("team")
	assert.True(t, team.CanPush && team.EnableWhitelist && team.EnableMergeWhitelist)
	assert.Equal(t, []int64{2}, team.WhitelistUserIDs)
	assert.Equal(t, []int64{2}, team.MergeWhitelistUserIDs)
	locked := rule("locked")
	assert.False(t, locked.CanPush)
	assert.True(t, locked.EnableMergeWhitelist)
	assert.Empty(t, locked.MergeWhitelistUserIDs)
	hidden := rule("hidden")
	assert.False(t, hidden.CanPush)
	assert.True(t, hidden.BlockOnRejectedReviews)

	var e audit_model.Event
	has, err := db.GetEngine(ctx).Where("action = ?", audit_model.RepositoryBranchProtectionUpdate).Get(&e)
	require.NoError(t, err)
	require.True(t, has)
	assert.Equal(t, doer.ID, e.ActorID)
	assert.Contains(t, e.Metadata, "before")
	assert.Contains(t, e.Metadata, "after")

	// a retried import: one rule per branch, the lists are emptied and filled again
	both()
	rules, err := git_model.FindRepoProtectedBranchRules(ctx, repo.ID)
	require.NoError(t, err)
	assert.Len(t, rules, 6)
	assert.Equal(t, 6, events(audit_model.RepositoryBranchProtectionAdd))
	assert.Equal(t, 3, events(audit_model.RepositoryBranchProtectionUpdate), "only the restricted rule changed: emptied, then filled")

	// a retry after the source dropped its requirements: nothing of the old rule stays
	require.NoError(t, ImportProtection(ctx, doer, repo, []SourceProtection{{Branch: "main"}, {Branch: "locked"}, {Branch: "hidden"}}))
	for _, name := range []string{"main", "locked", "hidden"} {
		r := rule(name)
		assert.True(t, r.CanPush, name)
		assert.False(t, r.DismissStaleApprovals || r.BlockOnCodeownerReviews || r.BlockOnRejectedReviews || r.EnableStatusCheck || r.BlockOnOutdatedBranch ||
			r.RequireSignedCommits || r.BlockAdminMergeOverride || r.EnableWhitelist || r.EnableMergeWhitelist, name)
		assert.Zero(t, r.RequiredApprovals, name)
		assert.Empty(t, r.StatusCheckContexts, name)
	}

	refused := func(ctx context.Context, doer *user_model.User) {
		list := []SourceProtection{{Branch: "new", Restricted: true, UserIDs: []int64{2}}}
		require.Error(t, ImportProtection(ctx, doer, repo, list))
		require.Error(t, ImportProtectionUsers(ctx, doer, repo, list))
	}
	refused(ctx, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8}))
	assert.ErrorIs(t, ImportProtection(ctx, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8}), repo, nil), util.ErrPermissionDenied)
	// a site administrator with the instance-owner mark who is no member of the organisation
	_, err = db.GetEngine(ctx).ID(8).Cols("is_admin").Update(&user_model.User{IsAdmin: true})
	require.NoError(t, err)
	mark := slithub_role.RoleRef{Key: slithub_role_model.KeyInstanceOwnerMark}
	require.NoError(t, slithub_role.AssignInstance(ctx, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1}), mark, "user8"))
	refused(ctx, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8}))
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refused(cancelled, doer)
	assert.Equal(t, 6, events(audit_model.RepositoryBranchProtectionAdd))
}
