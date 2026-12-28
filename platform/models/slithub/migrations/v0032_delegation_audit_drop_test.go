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

func TestV32CreateDelegationAuditDrop(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v32CreateDelegationAuditDrop(t.Context(), x))
	require.NoError(t, v32CreateDelegationAuditDrop(t.Context(), x)) // a second run changes nothing

	for _, tbl := range []string{"slithub_delegation_grant", "slithub_delegation_consent", "slithub_audit_drop"} {
		ok, err := x.IsTableExist(tbl)
		require.NoError(t, err)
		assert.True(t, ok, tbl)
	}
	_, err = x.Insert(&v32DelegationConsent{UserID: 1, OrgID: 2, CreatedUnix: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v32DelegationConsent{UserID: 1, OrgID: 2, CreatedUnix: 2})
	assert.Error(t, err)
}
