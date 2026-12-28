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

func TestV65InvitationSignup(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v26CreateInvitationsSharing(t.Context(), x))
	_, err = x.Insert(&v26Invitation{Kind: "team", Email: "a@example.com", CreatedUnix: 1})
	require.NoError(t, err)
	indexes := func() int64 {
		n, err := x.Table("sqlite_master").Where("type = 'index' AND tbl_name = 'slithub_invitation'").Count()
		require.NoError(t, err)
		return n
	}
	before := indexes()
	require.Positive(t, before)

	require.NoError(t, v65InvitationSignup(t.Context(), x))
	require.NoError(t, v65InvitationSignup(t.Context(), x)) // safe to run twice

	row := &v65Invitation{}
	has, err := x.Where("email = ?", "a@example.com").Get(row)
	require.NoError(t, err)
	require.True(t, has)
	assert.Zero(t, row.Signup, "an old row opens no sign-up")
	assert.Equal(t, before, indexes())
}
