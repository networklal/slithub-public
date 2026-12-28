// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package scim

import (
	"testing"

	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/builder"
)

func TestKeepDeprovisioned(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, Insert(ctx, &Mapping{Kind: KindUser, LocalID: 2, ExternalID: "e2"}))
	m := &Mapping{Kind: KindUser, LocalID: 4, ExternalID: "e4"}
	require.NoError(t, Insert(ctx, m))
	m.DeprovisionedUnix = 5
	require.NoError(t, Update(ctx, m, "deprovisioned_unix"))

	users := []*user_model.User{{ID: 2}, {ID: 4}, {ID: 5}}
	got := KeepDeprovisioned(ctx, users)
	ids := []int64{}
	for _, u := range got {
		ids = append(ids, u.ID)
	}
	assert.Equal(t, []int64{2, 5}, ids)

	assert.True(t, IsSCIMUser(ctx, 4))
	assert.False(t, IsTokenAccount(ctx, 4))
	rows, total, err := List(ctx, KindUser, builder.Eq{"external_id": "e4"}, 0, 10)
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	assert.Len(t, rows, 1)
	n, err := DeleteUserRows(ctx, 4)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	assert.False(t, IsSCIMUser(ctx, 4))
}
