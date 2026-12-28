// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
	"xorm.io/xorm/names"
)

func TestV26InvitationsSharing(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v26CreateInvitationsSharing(t.Context(), x))
	require.NoError(t, v26CreateInvitationsSharing(t.Context(), x)) // safe to run twice

	_, err = x.Insert(&v26Invitation{Kind: "team", Email: "a@example.com", CreatedUnix: 1})
	require.NoError(t, err)
	n, err := x.Table("slithub_invitation").Where("email = ? AND token_hash IS NULL", "a@example.com").Count()
	require.NoError(t, err)
	assert.EqualValues(t, 1, n) // team rows carry no token hash

	_, err = x.Insert(&v26Share{Kind: "repo", TargetID: 1, GroupID: 2, MaxRole: "guest"})
	require.NoError(t, err)
	_, err = x.Insert(&v26Share{Kind: "repo", TargetID: 1, GroupID: 2, MaxRole: "owner"})
	assert.Error(t, err) // unique (kind, target_id, group_id)

	_, err = x.Insert(&v26AccessExpiry{Kind: "team", TargetID: 1, UserID: 3, ExpiresUnix: 9})
	require.NoError(t, err)
	_, err = x.Insert(&v26AccessExpiry{Kind: "team", TargetID: 1, UserID: 3, ExpiresUnix: 10})
	assert.Error(t, err) // unique (kind, target_id, user_id)

	_, err = x.Insert(&v26SharePolicy{OrgID: 5, PreventSharing: true})
	require.NoError(t, err)
}
