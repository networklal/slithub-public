// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"fmt"
	"testing"
	"time"

	"gitea.dev/models/db"
	slithub_outside_model "gitea.dev/models/slithub/outside"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	api "gitea.dev/modules/structs"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// formerOf runs FormerCollaborators for repository 3 of organisation 3 as doer on path.
func formerOf(t *testing.T, path string, doer int64) ([]*api.SlithubFormerAccess, bool, bool) {
	t.Helper()
	ctx, _ := contexttest.MockContext(t, path)
	contexttest.LoadUser(t, ctx, doer)
	contexttest.LoadRepo(t, ctx, 3)
	FormerCollaborators(ctx)
	rows, ok := ctx.Data["SlithubFormerCollaborators"].([]*api.SlithubFormerAccess)
	_, paged := ctx.Data["Page"]
	return rows, ok, paged || ctx.Written()
}

// X13-23: the former-collaborator section is paged at 50 rows.
func TestFormerCollaboratorsPaged(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	now := time.Now().Unix()
	for i := range 51 {
		name := fmt.Sprintf("x13b-former-%d", i)
		u := &user_model.User{Name: name, LowerName: name, Email: name + "@example.com", IsActive: true}
		require.NoError(t, db.Insert(ctx, u))
		require.NoError(t, db.Insert(ctx, &slithub_outside_model.Snapshot{Kind: slithub_outside_model.KindCollaborator, OrgID: 3, RepoID: 3, UserID: u.ID,
			Reason: slithub_outside_model.ReasonRemove, Data: "{}", CreatedUnix: now - int64(i)}))
	}
	rows, ok, paged := formerOf(t, "/org3/repo3/settings/collaboration", 2)
	require.True(t, ok)
	assert.True(t, paged, "the pager is set")
	assert.Len(t, rows, 50)
	rows, ok, _ = formerOf(t, "/org3/repo3/settings/collaboration?page=2", 2)
	require.True(t, ok)
	require.Len(t, rows, 1)
	assert.Equal(t, "x13b-former-50", rows[0].User.UserName)
}

// S32 6(b): a doer who may not reinstate gets no former-collaborator data and no response.
func TestFormerCollaboratorsWebDataHidden(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, db.Insert(t.Context(), &slithub_outside_model.Snapshot{Kind: slithub_outside_model.KindCollaborator, OrgID: 3, RepoID: 3, UserID: 5,
		Reason: slithub_outside_model.ReasonRemove, Data: "{}", CreatedUnix: time.Now().Unix()}))
	_, ok, written := formerOf(t, "/org3/repo3/settings/collaboration", 8)
	assert.False(t, ok, "no SlithubFormerCollaborators")
	assert.False(t, written, "no pager and no response")
	rows, ok, _ := formerOf(t, "/org3/repo3/settings/collaboration", 2)
	require.True(t, ok)
	assert.Len(t, rows, 1, "control: the owner sees the row")
}
