// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package diffview

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMaxFiles(t *testing.T) {
	assert.Equal(t, 1, MaxFiles(true, false, 100))
	assert.Equal(t, 100, MaxFiles(true, true, 100))
	assert.Equal(t, 100, MaxFiles(false, false, 100))
}

func TestEnabled(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	ctx := t.Context()
	saved := func() string {
		v, err := user_model.GetUserSetting(ctx, doer.ID, SettingKey, "unset")
		require.NoError(t, err)
		return v
	}

	assert.False(t, Enabled(ctx, doer, ""))
	assert.Equal(t, "unset", saved())
	assert.True(t, Enabled(ctx, doer, "true"))
	assert.Equal(t, "true", saved())
	assert.True(t, Enabled(ctx, doer, "")) // the choice persists
	assert.False(t, Enabled(ctx, doer, "false"))
	assert.Equal(t, "false", saved())

	// anonymous: the form value for this request only, nothing written
	n, err := db.GetEngine(ctx).Where("setting_key = ?", SettingKey).Count(new(user_model.Setting))
	require.NoError(t, err)
	assert.True(t, Enabled(ctx, nil, "true"))
	assert.False(t, Enabled(ctx, nil, ""))
	n2, err := db.GetEngine(ctx).Where("setting_key = ?", SettingKey).Count(new(user_model.Setting))
	require.NoError(t, err)
	assert.Equal(t, n, n2)
}
