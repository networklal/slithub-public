// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository // slithub: BR-PLANS-01-011

import (
	"context"
	"os/exec"
	"testing"

	actions_model "gitea.dev/models/actions"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	checksource_model "gitea.dev/models/slithub/checksource"
	environment_model "gitea.dev/models/slithub/environment"
	mergerule_model "gitea.dev/models/slithub/mergerule"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// renameSetup loads fresh data with empty audit, protection, environment, approval rule and check source tables.
func renameSetup(t *testing.T) (context.Context, *repo_model.Repository, *user_model.User) {
	unittest.PrepareTestEnv(t)
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	ctx := t.Context()
	for _, bean := range []any{
		new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(git_model.ProtectedBranch),
		new(environment_model.Environment), new(environment_model.Branch), new(mergerule_model.Rule), new(mergerule_model.Approver),
		new(checksource_model.Source),
	} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}))
	return ctx, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}), unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
}

func renameEvents(t *testing.T, action string) int64 {
	n, err := db.GetEngine(t.Context()).Where("action = ?", action).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

func addRules(t *testing.T, repoID int64, scopes ...[]string) []int64 {
	var ids []int64
	for i, scope := range scopes {
		rule := &mergerule_model.Rule{RepoID: repoID, Name: string(rune('a' + i)), Branches: scope}
		require.NoError(t, mergerule_model.InsertRule(t.Context(), rule, []int64{2}, nil))
		ids = append(ids, rule.ID)
	}
	return ids
}

func scopesOf(t *testing.T, repoID int64) (scopes [][]string) {
	rules, err := mergerule_model.ListRules(t.Context(), repoID)
	require.NoError(t, err)
	for _, r := range rules {
		users, _, err := mergerule_model.Approvers(t.Context(), r.ID)
		require.NoError(t, err)
		assert.Equal(t, []int64{2}, users, "approvers of rule %s", r.Name)
		scopes = append(scopes, r.Branches)
	}
	return scopes
}

func applicable(t *testing.T, repoID int64, base string) (names []string) {
	pb, err := git_model.GetFirstMatchProtectedBranchRule(t.Context(), repoID, base)
	require.NoError(t, err)
	rules, err := mergerule_model.Applicable(t.Context(), pb, &issues_model.PullRequest{BaseRepoID: repoID, BaseBranch: base})
	require.NoError(t, err)
	for _, r := range rules {
		names = append(names, r.Name)
	}
	return names
}

// BR-PLANS-01-011: exact custom patterns of an environment follow a rename.
func TestRenameBranchMovesEnvironmentPattern(t *testing.T) {
	environments := func(t *testing.T, ctx context.Context) []*environment_model.Environment {
		var envs []*environment_model.Environment
		for _, c := range []struct {
			repo     int64
			name     string
			patterns []string
		}{{1, "a", []string{"master", "rel/*"}}, {1, "b", []string{"master", "main"}}, {2, "c", []string{"master"}}} {
			env := &environment_model.Environment{RepoID: c.repo, Name: c.name, LowerName: c.name, BranchPolicy: environment_model.PolicyCustom}
			require.NoError(t, db.Insert(ctx, env))
			for _, p := range c.patterns {
				require.NoError(t, db.Insert(ctx, &environment_model.Branch{EnvironmentID: env.ID, Name: p}))
			}
			envs = append(envs, env)
		}
		return envs
	}
	patterns := func(t *testing.T, env *environment_model.Environment) (names []string) {
		list, err := environment_model.Branches(t.Context(), env.ID)
		require.NoError(t, err)
		for _, b := range list {
			names = append(names, b.Name)
		}
		return names
	}

	t.Run("renamed", func(t *testing.T) {
		ctx, repo, doer := renameSetup(t)
		require.NoError(t, db.Insert(ctx, &git_model.ProtectedBranch{RepoID: repo.ID, RuleName: "master", CanPush: true}))
		envs := environments(t, ctx)
		msg, err := RenameBranch(ctx, repo, doer, "master", "main")
		require.NoError(t, err)
		require.Empty(t, msg)
		assert.Equal(t, []string{"main", "rel/*"}, patterns(t, envs[0]))
		assert.Equal(t, []string{"main"}, patterns(t, envs[1]))
		assert.Equal(t, []string{"master"}, patterns(t, envs[2]))
		assert.EqualValues(t, 2, renameEvents(t, "environment_update"))

		require.NoError(t, db.Insert(ctx, &git_model.Branch{RepoID: repo.ID, Name: "master", PusherID: doer.ID}))
		for ref, want := range map[string]bool{"refs/heads/main": true, "refs/heads/master": false} {
			ok, err := environment_model.BranchAllowed(ctx, envs[0], &actions_model.ActionRun{RepoID: repo.ID, Ref: ref})
			require.NoError(t, err)
			assert.Equal(t, want, ok, ref)
		}
	})

	t.Run("refused by git", func(t *testing.T) {
		ctx, repo, doer := renameSetup(t)
		require.NoError(t, db.Insert(ctx, &git_model.ProtectedBranch{RepoID: repo.ID, RuleName: "master", CanPush: true}))
		envs := environments(t, ctx)
		addRules(t, repo.ID, []string{"master"})
		require.NoError(t, exec.Command("git", "-C", gitrepo.RepoLocalPath(repo), "update-ref", "refs/heads/main", "refs/heads/master").Run())

		_, err := RenameBranch(ctx, repo, doer, "master", "main")
		require.Error(t, err)
		assert.Equal(t, []string{"master", "rel/*"}, patterns(t, envs[0]))
		assert.Equal(t, []string{"master", "main"}, patterns(t, envs[1]))
		assert.Equal(t, [][]string{{"master"}}, scopesOf(t, repo.ID))
		assert.Zero(t, renameEvents(t, "environment_update"))
		assert.Zero(t, renameEvents(t, "approval_rule_update"))
	})
}

// BR-CR-04-008: exact scope entries of an approval rule follow a rename of a protected branch.
func TestRenameBranchMovesApprovalScope(t *testing.T) {
	t.Run("moved", func(t *testing.T) {
		ctx, repo, doer := renameSetup(t)
		require.NoError(t, db.Insert(ctx, &git_model.ProtectedBranch{RepoID: repo.ID, RuleName: "master", CanPush: true}))
		addRules(t, repo.ID, []string{"master"}, []string{"Master", "dev"}, []string{"master", "main"}, []string{"rel*"}, []string{})

		msg, err := RenameBranch(ctx, repo, doer, "master", "main")
		require.NoError(t, err)
		require.Empty(t, msg)
		assert.Equal(t, [][]string{{"main"}, {"main", "dev"}, {"main"}, {"rel*"}, {}}, scopesOf(t, repo.ID))
		assert.Equal(t, []string{"a", "b", "c", "e"}, applicable(t, repo.ID, "main"))
		assert.EqualValues(t, 3, renameEvents(t, "approval_rule_update"))
	})

	t.Run("case only", func(t *testing.T) {
		ctx, repo, doer := renameSetup(t)
		require.NoError(t, db.Insert(ctx, &git_model.ProtectedBranch{RepoID: repo.ID, RuleName: "master", CanPush: true}))
		addRules(t, repo.ID, []string{"master", "dev"}, []string{"master", "Master"})

		msg, err := RenameBranch(ctx, repo, doer, "master", "Master")
		require.NoError(t, err)
		require.Empty(t, msg)
		assert.Equal(t, [][]string{{"Master", "dev"}, {"Master"}}, scopesOf(t, repo.ID))
		assert.Equal(t, []string{"a", "b"}, applicable(t, repo.ID, "Master"))
		assert.EqualValues(t, 2, renameEvents(t, "approval_rule_update"))
	})

	t.Run("no rule named like the branch", func(t *testing.T) {
		ctx, repo, _ := renameSetup(t)
		require.NoError(t, db.Insert(ctx, &git_model.ProtectedBranch{RepoID: repo.ID, RuleName: "Branch*", CanPush: true}))
		addRules(t, repo.ID, []string{"Branch2"})
		require.NoError(t, AddOrUpdateCollaborator(ctx, repo, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4}), perm.AccessModeWrite))
		writer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})

		msg, err := RenameBranch(ctx, repo, writer, "branch2", "x")
		require.NoError(t, err)
		require.Empty(t, msg)
		assert.Equal(t, [][]string{{"Branch2"}}, scopesOf(t, repo.ID))
		assert.Zero(t, renameEvents(t, "approval_rule_update"))
		assert.Equal(t, []string{"a"}, applicable(t, repo.ID, "Branch2"))
	})
}
