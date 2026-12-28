// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
)

func TestV10AuditStream(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	ok, err := x.IsTableExist("slithub_audit_stream_receiver")
	require.NoError(t, err)
	assert.True(t, ok)
	_, err = x.Insert(&v10AuditStreamReceiver{URL: "http://rx.example/", SecretEncrypted: "s", Actions: "[]", Active: true})
	require.NoError(t, err)
	require.NoError(t, v10CreateAuditStreamReceiver(t.Context(), x)) // a second run changes nothing
	n, err := x.Count(new(v10AuditStreamReceiver))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
}
