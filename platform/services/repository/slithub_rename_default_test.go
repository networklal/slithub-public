// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository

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
	slithub_branchrule "gitea.dev/services/slithub/branchrule"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-REPO-05-001: the untouched default rule renamed with its branch does not take precedence over a user's rule
func TestRenameDefaultBranchYields(t *testing.T) {
	for _, userRule := range []bool{true, false} {
		unittest.PrepareTestEnv(t)
		defer test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase)()
		ctx := t.Context()
		for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(git_model.ProtectedBranch)} {
			_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
			require.NoError(t, err)
		}
		require.NoError(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}))
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
		doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
		require.NoError(t, slithub_branchrule.ProtectDefault(ctx, doer, repo))
		if userRule {
			require.NoError(t, db.Insert(ctx, &git_model.ProtectedBranch{RepoID: repo.ID, RuleName: "release/*", CanPush: true, RequiredApprovals: 1}))
		}

		msg, err := RenameBranch(ctx, repo, doer, repo.DefaultBranch, "release/1")
		require.NoError(t, err)
		require.Empty(t, msg)

		rule, err := git_model.GetFirstMatchProtectedBranchRule(ctx, repo.ID, "release/1")
		require.NoError(t, err)
		require.NotNil(t, rule)
		marker, err := branchrule_model.GetDefault(ctx, repo.ID)
		require.NoError(t, err)
		removed, err := db.GetEngine(ctx).Where("action = ?", string(audit_model.RepositoryBranchProtectionRemove)).Count(new(audit_model.Event))
		require.NoError(t, err)
		if userRule {
			assert.Equal(t, "release/*", rule.RuleName)
			assert.Nil(t, marker)
			assert.EqualValues(t, 1, removed)
		} else {
			assert.Equal(t, "release/1", rule.RuleName)
			assert.NotNil(t, marker)
			assert.Zero(t, removed)
		}
	}
}
