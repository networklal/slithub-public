// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"path/filepath"
	"testing"

	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/bindcred"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
	"xorm.io/xorm/names"
)

type v17LoginSource struct {
	ID   int64 `xorm:"pk autoincr"`
	Type int
	Name string
	Cfg  string `xorm:"TEXT"`
}

func (v17LoginSource) TableName() string { return "login_source" }

func TestV0017Directory(t *testing.T) {
	defer test.MockVariableValue(&setting.SecretKey, "v17-test-key")()
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, x.Sync(new(v17LoginSource)))
	ldapRow := &v17LoginSource{Type: v17TypeLDAP, Name: "corp", Cfg: `{"BindDN":"cn=svc,dc=corp","BindPasswordEncrypt":"x"}`}
	dbRow := &v17LoginSource{Type: 1, Name: "local", Cfg: `{"BindDN":"cn=keep"}`}
	_, err = x.Insert(ldapRow, dbRow)
	require.NoError(t, err)

	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, v17Directory(t.Context(), x))

	ok, err := x.IsTableExist("slithub_auth_source")
	require.NoError(t, err)
	assert.True(t, ok)

	got := &v17LoginSource{ID: ldapRow.ID}
	_, err = x.Get(got)
	require.NoError(t, err)
	assert.NotContains(t, got.Cfg, "cn=svc")
	cfg := map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(got.Cfg), &cfg))
	assert.Equal(t, "", cfg["BindDN"])
	assert.Equal(t, "x", cfg["BindPasswordEncrypt"])
	assert.Equal(t, "cn=svc,dc=corp", bindcred.Open(cfg["BindDNEncrypt"].(string), ""))

	other := &v17LoginSource{ID: dbRow.ID}
	_, err = x.Get(other)
	require.NoError(t, err)
	assert.JSONEq(t, `{"BindDN":"cn=keep"}`, other.Cfg)
}
