// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergerule_test

import (
	"testing"

	"gitea.dev/models/db"
	erasure_model "gitea.dev/models/slithub/erasure"
	"gitea.dev/models/slithub/mergerule"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func insert(t *testing.T, repoID int64, name string, required int, users, teams []int64, branches ...string) *mergerule.Rule {
	r := &mergerule.Rule{RepoID: repoID, Name: name, RequiredApprovals: required, Branches: branches}
	require.NoError(t, mergerule.InsertRule(t.Context(), r, users, teams))
	return r
}

func TestUpdateRuleTouches(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	r := insert(t, 1, "a", 1, []int64{2}, nil)
	_, err := db.GetEngine(t.Context()).Exec("UPDATE slithub_approval_rule SET updated_unix=1 WHERE id=?", r.ID)
	require.NoError(t, err)
	r, err = mergerule.GetRule(t.Context(), 1, r.ID)
	require.NoError(t, err)
	require.NoError(t, mergerule.UpdateRule(t.Context(), r, []int64{4}, nil))
	got, err := mergerule.GetRule(t.Context(), 1, r.ID)
	require.NoError(t, err)
	assert.Greater(t, int64(got.UpdatedUnix), int64(1))
	users, teams, err := mergerule.Approvers(t.Context(), r.ID)
	require.NoError(t, err)
	assert.Equal(t, []int64{4}, users)
	assert.Empty(t, teams)
	_, err = mergerule.GetRule(t.Context(), 2, r.ID)
	assert.ErrorIs(t, err, util.ErrNotExist, "another repository's ID")
}

func TestDeleteRepoRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	gone := insert(t, 1, "a", 1, []int64{2}, nil)
	kept := insert(t, 2, "a", 1, []int64{2}, nil)
	require.NoError(t, mergerule.DeleteRepoRows(t.Context(), 1))
	rules, err := mergerule.ListRules(t.Context(), 1)
	require.NoError(t, err)
	assert.Empty(t, rules)
	unittest.AssertNotExistsBean(t, &mergerule.Approver{RuleID: gone.ID})
	unittest.AssertExistsAndLoadBean(t, &mergerule.Approver{RuleID: kept.ID})
}

func TestEraseUserRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	r := insert(t, 1, "a", 1, []int64{2, 4}, []int64{2})
	n, err := mergerule.DeleteUserRows(t.Context(), 2)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	assert.Contains(t, erasure_model.CleanerNames(), "slithub_approval_rule_approver")
	users, teams, err := mergerule.Approvers(t.Context(), r.ID)
	require.NoError(t, err)
	assert.Equal(t, []int64{4}, users)
	assert.Equal(t, []int64{2}, teams)
}
