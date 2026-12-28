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

func TestV27InstallableApps(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v27CreateInstallableApps(t.Context(), x))
	require.NoError(t, v27CreateInstallableApps(t.Context(), x)) // safe to run twice

	_, err = x.Insert(&v27App{OwnerID: 1, LowerName: "a", Name: "A", Visibility: "public", BotID: 10})
	require.NoError(t, err)
	_, err = x.Insert(&v27App{OwnerID: 1, LowerName: "a", Name: "a", Visibility: "public", BotID: 11})
	assert.Error(t, err) // unique (owner_id, lower_name)

	_, err = x.Insert(&v27Installation{AppID: 1, AccountID: 2, Target: "user"})
	require.NoError(t, err)
	_, err = x.Insert(&v27Installation{AppID: 1, AccountID: 2, Target: "user"})
	assert.Error(t, err) // unique (app_id, account_id, target)
	n, err := x.Table("slithub_app_installation").Where("pending_permissions = ''").Count()
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)

	_, err = x.Insert(&v27InstallationRepo{InstallationID: 1, RepoID: 3})
	require.NoError(t, err)
	_, err = x.Insert(&v27InstallationRepo{InstallationID: 1, RepoID: 3})
	assert.Error(t, err) // unique (installation_id, repo_id)

	for _, bean := range []any{&v27Request{AppID: 1, OrgID: 2, RequesterID: 3, Status: "pending"}, &v27Key{AppID: 1, PublicKey: "k", Fingerprint: "f"}, &v27Token{TokenID: 5, InstallationID: 1}} {
		_, err = x.Insert(bean)
		require.NoError(t, err)
	}
}
