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

func TestV50CreateMirrorSSH(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "m.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v50CreateMirrorSSH(t.Context(), x))
	require.NoError(t, v50CreateMirrorSSH(t.Context(), x)) // a second run changes nothing
	row := func() *v50MirrorSSH {
		return &v50MirrorSSH{PushMirrorID: 1, RepoID: 1, PublicKey: "p", PrivateKey: "s", Host: "h", Port: "22"}
	}
	_, err = x.Insert(row())
	require.NoError(t, err)
	_, err = x.Insert(row())
	assert.Error(t, err, "one row per push mirror")
}
