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

func TestV35CreateSSORevocation(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v35CreateSSORevocation(t.Context(), x))
	require.NoError(t, v35CreateSSORevocation(t.Context(), x)) // safe to run twice

	ok, err := x.IsTableExist("slithub_sso_revocation")
	require.NoError(t, err)
	assert.True(t, ok)
	_, err = x.Insert(&v35SSORevocation{OwnerID: 0, Kind: "token", CredentialID: 1, UserID: 2, RevokedUnix: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v35SSORevocation{OwnerID: 0, Kind: "token", CredentialID: 1, UserID: 2, RevokedUnix: 2})
	assert.Error(t, err) // one row per unit, kind and credential
	_, err = x.Insert(&v35SSORevocation{OwnerID: 3, Kind: "token", CredentialID: 1, UserID: 2, RevokedUnix: 2})
	require.NoError(t, err)
}
