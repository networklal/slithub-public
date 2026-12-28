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

func TestV29SSOEnforcement(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v29CreateSSOEnforcement(t.Context(), x))
	require.NoError(t, v29CreateSSOEnforcement(t.Context(), x)) // safe to run twice

	for _, tbl := range []string{"slithub_sso_enforcement", "slithub_sso_session", "slithub_sso_authorization", "slithub_sso_removal"} {
		ok, err := x.IsTableExist(tbl)
		require.NoError(t, err)
		assert.True(t, ok, tbl)
	}
	_, err = x.Insert(&v29Enforcement{OwnerID: 7, EnforcedUnix: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v29Enforcement{OwnerID: 7, EnforcedUnix: 2})
	assert.Error(t, err)
	_, err = x.Insert(&v29Session{UserID: 1, SourceID: 2, ExpiresUnix: 3, CreatedUnix: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v29Session{UserID: 1, SourceID: 2, ExpiresUnix: 4, CreatedUnix: 1})
	assert.Error(t, err)
	_, err = x.Insert(&v29Authorization{OwnerID: 3, UserID: 1, Kind: "token", CredentialID: 9, CreatedBy: 1, CreatedUnix: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v29Authorization{OwnerID: 3, UserID: 1, Kind: "token", CredentialID: 9, CreatedBy: 1, CreatedUnix: 1})
	assert.Error(t, err)
	_, err = x.Insert(&v29Removal{OwnerID: 3, UserID: 1, TeamIDs: "[]", RemovedUnix: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v29Removal{OwnerID: 3, UserID: 1, TeamIDs: "[]", RemovedUnix: 1})
	assert.Error(t, err)
}
