// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package branchrule

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	branchrule_model "gitea.dev/models/slithub/branchrule"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T) (*repo_model.Repository, *user_model.User) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	t.Cleanup(test.MockVariableValue(&setting.Repository.DefaultBranch, "main"))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor), new(git_model.ProtectedBranch)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	repo.DefaultBranch = "main"
	require.NoError(t, repo_model.UpdateRepositoryColsNoAutoTime(t.Context(), repo, "default_branch"))
	return repo, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
}

func rules(t *testing.T, repoID int64) (names []string) {
	list, err := git_model.FindRepoProtectedBranchRules(t.Context(), repoID)
	require.NoError(t, err)
	for _, r := range list {
		names = append(names, r.RuleName)
	}
	return names
}

func events(t *testing.T, action audit_model.Action) []*audit_model.Event {
	var list []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(action)).Asc("id").Find(&list))
	return list
}

func marker(t *testing.T, repoID int64) int64 {
	d, err := branchrule_model.GetDefault(t.Context(), repoID)
	require.NoError(t, err)
	if d == nil {
		return 0
	}
	return d.RuleID
}

func setDefaultBranch(t *testing.T, repo *repo_model.Repository, name string) {
	repo.DefaultBranch = name
	require.NoError(t, repo_model.UpdateRepositoryColsNoAutoTime(t.Context(), repo, "default_branch"))
}

func TestDefaultName(t *testing.T) {
	assert.Equal(t, setting.Repository.DefaultBranch, defaultName(&repo_model.Repository{}))
	assert.Equal(t, "trunk", defaultName(&repo_model.Repository{DefaultBranch: "trunk"}))
}

func TestProtectDefault(t *testing.T) {
	repo, doer := prepare(t)
	require.NoError(t, ProtectDefault(t.Context(), doer, repo))
	rule := unittest.AssertExistsAndLoadBean(t, &git_model.ProtectedBranch{RepoID: repo.ID, RuleName: "main"})
	assert.True(t, rule.CanPush)
	assert.False(t, rule.CanForcePush)
	assert.False(t, rule.EnableWhitelist)
	assert.Equal(t, rule.ID, marker(t, repo.ID))
	added := events(t, audit_model.RepositoryBranchProtectionAdd)
	require.Len(t, added, 1)
	assert.Contains(t, added[0].Metadata, `"after":{"rule":"main"}`)
	assert.NotContains(t, added[0].Metadata, `"before"`)
	require.NoError(t, ProtectDefault(t.Context(), doer, repo))
	assert.Len(t, events(t, audit_model.RepositoryBranchProtectionAdd), 1, "a rule already matches")

	repo, doer = prepare(t)
	repo.IsArchived = true
	require.NoError(t, ProtectDefault(t.Context(), doer, repo))
	assert.Empty(t, rules(t, repo.ID))

	repo, doer = prepare(t)
	repo.DefaultBranch = ""
	require.NoError(t, ProtectDefault(t.Context(), doer, repo))
	require.NoError(t, ProtectDefault(t.Context(), doer, repo))
	assert.Equal(t, []string{setting.Repository.DefaultBranch}, rules(t, repo.ID))
	assert.Len(t, events(t, audit_model.RepositoryBranchProtectionAdd), 1)
}

func TestYield(t *testing.T) {
	protected := func(t *testing.T, branch string) (*repo_model.Repository, *user_model.User, int64) {
		repo, doer := prepare(t)
		setDefaultBranch(t, repo, branch)
		require.NoError(t, ProtectDefault(t.Context(), doer, repo))
		return repo, doer, marker(t, repo.ID)
	}
	for _, name := range []string{"main", "ma*"} {
		repo, doer, _ := protected(t, "main")
		require.NoError(t, Yield(t.Context(), doer, repo, name, 0))
		assert.Empty(t, rules(t, repo.ID), name)
		assert.Zero(t, marker(t, repo.ID), name)
		removed := events(t, audit_model.RepositoryBranchProtectionRemove)
		require.Len(t, removed, 1, name)
		assert.Contains(t, removed[0].Metadata, `"before":{"rule":"main"}`)
	}

	repo, doer, id := protected(t, "main")
	require.NoError(t, Yield(t.Context(), doer, repo, "release/*", 0))
	require.NoError(t, Yield(t.Context(), doer, repo, "main", id))
	assert.Equal(t, id, marker(t, repo.ID), "another branch, and the default rule itself")
	require.NoError(t, Adopt(t.Context(), id))
	require.NoError(t, Yield(t.Context(), doer, repo, "main", 0))
	assert.Equal(t, []string{"main"}, rules(t, repo.ID), "an adopted rule stays")

	repo, doer, id = protected(t, "main")
	setDefaultBranch(t, repo, "trunk")
	require.NoError(t, Yield(t.Context(), doer, repo, "trunk", 0))
	require.NoError(t, Yield(t.Context(), doer, repo, "tr*", 0))
	assert.Equal(t, id, marker(t, repo.ID), "the marker no longer guards the default branch")
	require.NoError(t, Yield(t.Context(), doer, repo, "main", 0))
	assert.Empty(t, rules(t, repo.ID), "the same name yields")

	repo, doer, _ = protected(t, "")
	require.NoError(t, Yield(t.Context(), doer, repo, "ma*", 0))
	assert.Empty(t, rules(t, repo.ID))
}

func TestFollowDefault(t *testing.T) {
	repo, doer := prepare(t)
	require.NoError(t, FollowDefault(t.Context(), doer, repo.ID))
	assert.Empty(t, rules(t, repo.ID), "no marker")

	require.NoError(t, ProtectDefault(t.Context(), doer, repo))
	id := marker(t, repo.ID)
	require.NoError(t, FollowDefault(t.Context(), doer, repo.ID))
	assert.Equal(t, id, marker(t, repo.ID), "the stored name is unchanged")
	assert.Empty(t, events(t, audit_model.RepositoryBranchProtectionRemove))
	assert.Len(t, events(t, audit_model.RepositoryBranchProtectionAdd), 1)

	setDefaultBranch(t, repo, "")
	require.NoError(t, FollowDefault(t.Context(), doer, repo.ID))
	assert.Equal(t, id, marker(t, repo.ID), "no default branch yet")

	setDefaultBranch(t, repo, "trunk")
	require.NoError(t, FollowDefault(t.Context(), doer, repo.ID))
	assert.Equal(t, []string{"trunk"}, rules(t, repo.ID))
	assert.NotEqual(t, id, marker(t, repo.ID))
	assert.Len(t, events(t, audit_model.RepositoryBranchProtectionRemove), 1)
	assert.Len(t, events(t, audit_model.RepositoryBranchProtectionAdd), 2)

	require.NoError(t, db.Insert(t.Context(), &git_model.ProtectedBranch{RepoID: repo.ID, RuleName: "dev"}))
	setDefaultBranch(t, repo, "dev")
	require.NoError(t, FollowDefault(t.Context(), doer, repo.ID))
	assert.Equal(t, []string{"dev"}, rules(t, repo.ID))
	assert.Zero(t, marker(t, repo.ID), "a user rule already matches the new name")
}

func TestNotifier(t *testing.T) {
	n := new(notifier)
	for name, call := range map[string]func(doer *user_model.User, repo *repo_model.Repository){
		"create":  func(d *user_model.User, r *repo_model.Repository) { n.CreateRepository(t.Context(), d, d, r) },
		"adopt":   func(d *user_model.User, r *repo_model.Repository) { n.AdoptRepository(t.Context(), d, d, r) },
		"fork":    func(d *user_model.User, r *repo_model.Repository) { n.ForkRepository(t.Context(), d, r, r) },
		"migrate": func(d *user_model.User, r *repo_model.Repository) { n.MigrateRepository(t.Context(), d, d, r) },
	} {
		repo, doer := prepare(t)
		call(doer, repo)
		assert.Equal(t, []string{"main"}, rules(t, repo.ID), name)
		assert.NotZero(t, marker(t, repo.ID), name)
	}

	// a default branch change on the settings page reaches the rule through this handler
	repo, doer := prepare(t)
	require.NoError(t, ProtectDefault(t.Context(), doer, repo))
	setDefaultBranch(t, repo, "trunk")
	n.ChangeDefaultBranch(t.Context(), repo)
	assert.Equal(t, []string{"trunk"}, rules(t, repo.ID))
}
