// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package branchrule

import (
	"testing"

	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReplaceEntries(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	values := func(ruleID int64) (out []string) {
		rows, err := Entries(ctx, ruleID)
		require.NoError(t, err)
		for _, r := range rows {
			out = append(out, r.List+"/"+r.Kind+"/"+r.Value)
		}
		return out
	}
	require.NoError(t, ReplaceEntries(ctx, 1, 1, ListPush, KindRole, []string{"owner", "developer"}))
	require.NoError(t, ReplaceEntries(ctx, 1, 1, ListBypassPR, KindUser, []string{"4", "5"}))
	require.NoError(t, ReplaceEntries(ctx, 1, 1, ListBypassPR, KindTeam, []string{"4"}))
	require.NoError(t, ReplaceEntries(ctx, 2, 1, ListPush, KindApp, []string{"4"}))
	require.NoError(t, ReplaceEntries(ctx, 1, 1, ListPush, KindRole, []string{"maintainer"}))
	assert.Equal(t, []string{"bypass_pr/user/4", "bypass_pr/user/5", "bypass_pr/team/4", "push/role/maintainer"}, values(1))

	n, err := DeleteUserEntries(ctx, 4) // the registered erasure cleaner
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	assert.Equal(t, []string{"bypass_pr/user/5", "bypass_pr/team/4", "push/role/maintainer"}, values(1))
	assert.Equal(t, []string{"push/app/4"}, values(2))
	require.NoError(t, DeleteTeamEntries(ctx, 4))
	require.NoError(t, DeleteListEntries(ctx, 1, ListPush))
	assert.Equal(t, []string{"bypass_pr/user/5"}, values(1))
	require.NoError(t, DeleteEntriesByRule(ctx, 1))
	assert.Empty(t, values(1))
	require.NoError(t, DeleteEntriesByRepo(ctx, 1))
	assert.Empty(t, values(2))
}
