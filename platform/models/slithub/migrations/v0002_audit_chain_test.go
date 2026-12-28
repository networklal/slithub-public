// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"path/filepath"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
	"xorm.io/xorm/names"
)

func TestV2CreateAuditChain(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, x.Sync(new(v2Event)))
	for i := 1; i <= 3; i++ {
		_, err := x.Insert(&v2Event{Action: "user:create", ActorID: 1, ActorName: "a", ScopeType: "user", ScopeID: 1, Origin: "api", Metadata: `{"k":1}`, TimestampUnix: int64(i)})
		require.NoError(t, err)
	}

	var first []v2ChainRow
	check := func() []v2ChainRow {
		var rows []v2ChainRow
		require.NoError(t, x.Asc("seq").Find(&rows))
		require.Len(t, rows, 3)
		for i, r := range rows {
			assert.Equal(t, int64(i+1), r.Seq)
		}
		head := &v2ChainHead{}
		_, err := x.ID(1).Get(head)
		require.NoError(t, err)
		assert.Equal(t, int64(3), head.Seq)
		assert.Equal(t, rows[2].Hash, head.Hash)
		return rows
	}
	require.NoError(t, Migrate(t.Context(), x))
	first = check()
	require.NoError(t, Migrate(t.Context(), x))
	assert.Equal(t, first, check())

	db.SetDefaultEngine(t.Context(), x)
	r, err := slithub_audit_model.Verify(t.Context())
	require.NoError(t, err)
	assert.True(t, r.OK)
	assert.Equal(t, int64(3), r.Checked)

	e := &v2Event{ID: 7, Action: "a", ActorID: -1, ActorName: "n", ActorCredential: "c", ImpersonatorID: 2, ImpersonatorName: "i",
		ScopeType: "repository", ScopeID: 3, ScopeName: "o/r", Origin: "ui", Message: "m", Metadata: "{}", IPAddress: "ip", TimestampUnix: 9}
	me := &audit_model.Event{ID: 7, Action: "a", ActorID: -1, ActorName: "n", ActorCredential: "c", ImpersonatorID: 2, ImpersonatorName: "i",
		ScopeType: "repository", ScopeID: 3, ScopeName: "o/r", Origin: "ui", Message: "m", Metadata: "{}", IPAddress: "ip", TimestampUnix: timeutil.TimeStamp(9)}
	assert.Equal(t, slithub_audit_model.Hash("p", 4, "s", 1, me), v2Hash("p", 4, "s", 1, e))
}

func TestV2CreateAuditChainHeadRow(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	for range 2 {
		require.NoError(t, v2CreateAuditChain(t.Context(), x))
		var heads []v2ChainHead
		require.NoError(t, x.Find(&heads))
		assert.Equal(t, []v2ChainHead{{ID: 1}}, heads)
	}
}
