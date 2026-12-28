// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package directory_test

import (
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_directory_model "gitea.dev/models/slithub/directory"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeactivateSource(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	for _, name := range []string{"x11c-a", "x11c-b"} {
		_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, cfg) VALUES (?, ?, ?, ?)", auth.SAML, name, true, `{}`)
		require.NoError(t, err)
	}
	var id int64
	has, err := db.GetEngine(ctx).Table("login_source").Cols("id").Where("name = ?", "x11c-a").Get(&id)
	require.NoError(t, err)
	require.True(t, has)
	require.NoError(t, slithub_directory_model.DeactivateSource(ctx, id))

	active := func(name string) bool {
		var on bool
		has, err := db.GetEngine(ctx).Table("login_source").Cols("is_active").Where("name = ?", name).Get(&on)
		require.NoError(t, err)
		require.True(t, has)
		return on
	}
	assert.False(t, active("x11c-a"), "the source is switched off by ID")
	assert.True(t, active("x11c-b"), "another source is untouched")
}
