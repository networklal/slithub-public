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

func TestV41CreateIPAllow(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v41CreateIPAllow(t.Context(), x))
	require.NoError(t, v41CreateIPAllow(t.Context(), x)) // safe to run twice

	ok, err := x.IsTableExist("slithub_ip_allow")
	require.NoError(t, err)
	assert.True(t, ok)
	_, err = x.Insert(&v41IPAllow{OwnerID: 3, CIDR: "192.0.2.0/24", CreatedBy: 2})
	require.NoError(t, err)
	_, err = x.Insert(&v41IPAllow{OwnerID: 3, CIDR: "192.0.2.0/24", CreatedBy: 2})
	assert.Error(t, err, "unique per owner")
}
