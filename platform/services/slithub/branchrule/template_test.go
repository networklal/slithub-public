// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package branchrule_test

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	branchrule_model "gitea.dev/models/slithub/branchrule"
	checksource_model "gitea.dev/models/slithub/checksource"
	environment_model "gitea.dev/models/slithub/environment"
	mergerule_model "gitea.dev/models/slithub/mergerule"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	repo_service "gitea.dev/services/repository"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTemplateDefault(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	template := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	generated := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})
	clean := func() {
		_, err := db.GetEngine(ctx).In("repo_id", template.ID, generated.ID).Delete(new(git_model.ProtectedBranch))
		require.NoError(t, err)
		require.NoError(t, branchrule_model.DeleteByRepo(ctx, template.ID))
	}
	insert := func(name string, isDefault bool) {
		rule := &git_model.ProtectedBranch{RepoID: template.ID, RuleName: name}
		require.NoError(t, db.Insert(ctx, rule))
		if isDefault {
			require.NoError(t, branchrule_model.InsertDefault(ctx, template.ID, rule.ID))
		}
	}
	copied := func() (names []string) {
		require.NoError(t, repo_service.GenerateProtectedBranch(ctx, template, generated))
		list, err := git_model.FindRepoProtectedBranchRules(ctx, generated.ID)
		require.NoError(t, err)
		for _, r := range list {
			names = append(names, r.RuleName)
		}
		return names
	}

	clean()
	insert("main", true)
	assert.Empty(t, copied(), "the untouched default rule is not copied")

	clean()
	insert("main", true)
	insert("release/*", false)
	assert.Equal(t, []string{"release/*"}, copied())

	clean()
	insert("main", false)
	assert.Equal(t, []string{"main"}, copied(), "an adopted rule is copied")

	// BR-REPO-05-007: the pins go with their rule
	clean()
	for _, bean := range []any{new(checksource_model.Source), new(environment_model.Environment), new(environment_model.Branch), new(mergerule_model.Rule), new(mergerule_model.Approver)} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	insert("main", false)
	insert("release/*", false)
	pinned := unittest.AssertExistsAndLoadBean(t, &git_model.ProtectedBranch{RepoID: template.ID, RuleName: "main"})
	pins := map[string]int64{"ci": 2, "build": user_model.ActionsUserID}
	require.NoError(t, db.WithTx(ctx, func(ctx context.Context) error {
		return checksource_model.Replace(ctx, template.ID, pinned.ID, pins)
	}))
	copied()
	of := func(repoID int64, name string) map[string]int64 {
		rule := unittest.AssertExistsAndLoadBean(t, &git_model.ProtectedBranch{RepoID: repoID, RuleName: name})
		list, err := checksource_model.ListByRule(ctx, rule.ID)
		require.NoError(t, err)
		res := map[string]int64{}
		for _, s := range list {
			assert.Equal(t, repoID, s.RepoID)
			res[s.Context] = s.SourceUserID
		}
		return res
	}
	assert.Equal(t, pins, of(generated.ID, "main"))
	assert.Empty(t, of(generated.ID, "release/*"))
	assert.Equal(t, pins, of(template.ID, "main"))
}
