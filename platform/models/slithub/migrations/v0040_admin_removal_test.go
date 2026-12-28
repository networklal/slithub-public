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

// TestV40AdminRemoval (X17f section 3): rows of every state from the version 39 schema keep their values and indexes;
// the requests that are over read ended, the others stay unknown; a second run changes nothing.
func TestV40AdminRemoval(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "a.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v7CreateErasure(t.Context(), x)) // no later migration up to 39 changes slithub_erasure
	states := map[string]string{"pending": "", "running": "", "failed": "", "done": "ended", "cancelled": "ended"}
	for state := range states {
		_, err := x.Insert(&v7Erasure{
			Kind: "delete", SubjectType: "user", UserID: 7, State: state, PriorProhibitLogin: true, PriorIsAdmin: true,
			PriorMaxRepoCreation: -1, RequestedBy: 1, RequestedUnix: 10, DueUnix: 20, StartedUnix: 30, Failure: "f " + state, Report: `{"issues_deleted":3}`,
		})
		require.NoError(t, err)
	}
	var before []*v7Erasure
	require.NoError(t, x.Asc("id").Find(&before))
	require.Len(t, before, len(states))
	indexes := func() (out []string) {
		rows, err := x.QueryString("SELECT name, sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 'slithub_erasure' ORDER BY name")
		require.NoError(t, err)
		for _, r := range rows {
			out = append(out, r["name"]+" "+r["sql"])
		}
		return out
	}
	old := indexes()
	require.Len(t, old, 2, "user_id and state")

	for run := range 2 {
		require.NoError(t, v40AddAdminRemoval(t.Context(), x), "run %d", run+1)
		var after []*v7Erasure
		require.NoError(t, x.Asc("id").Find(&after))
		assert.Equal(t, before, after, "run %d", run+1)
		assert.Equal(t, old, indexes(), "run %d", run+1)
		for state, want := range states {
			var hold string
			has, err := x.Table("slithub_erasure").Cols("login_hold").Where("state = ?", state).Get(&hold)
			require.NoError(t, err)
			require.True(t, has, state)
			assert.Equal(t, want, hold, "%s, run %d", state, run+1)
		}
		if run == 0 { // what the new build stores between two runs stays
			_, err := x.Exec("UPDATE slithub_erasure SET login_hold = 'held' WHERE state = 'failed'")
			require.NoError(t, err)
			states["failed"] = "held"
			_, err = x.Insert(&v40PurgeHold{UserID: 7, ErasureID: 1})
			require.NoError(t, err)
		}
	}
	n, err := x.Count(new(v40PurgeHold))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
}
