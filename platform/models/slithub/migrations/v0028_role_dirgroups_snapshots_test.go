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

func TestV28CreateRoleDirgroupsSnapshots(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v28CreateRoleDirgroupsSnapshots(t.Context(), x))
	require.NoError(t, v28CreateRoleDirgroupsSnapshots(t.Context(), x)) // safe to run twice

	_, err = x.Insert(&v28DirGroup{SourceID: 1, LowerName: "devs", Name: "Devs"})
	require.NoError(t, err)
	_, err = x.Insert(&v28DirGroup{SourceID: 1, LowerName: "devs", Name: "DEVS"})
	assert.Error(t, err) // unique (source_id, lower_name)
	_, err = x.Insert(&v28DirMember{DirgroupID: 1, UserID: 2})
	require.NoError(t, err)
	_, err = x.Insert(&v28DirMember{DirgroupID: 1, UserID: 2})
	assert.Error(t, err) // unique (dirgroup_id, user_id)
	_, err = x.Insert(&v28Snapshot{Kind: "member", OrgID: 3, UserID: 2, Reason: "remove", Data: "{}", CreatedUnix: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v28Snapshot{Kind: "member", OrgID: 3, UserID: 2, Reason: "remove", Data: "{}", CreatedUnix: 2})
	assert.Error(t, err) // unique (kind, org_id, repo_id, user_id)
}
