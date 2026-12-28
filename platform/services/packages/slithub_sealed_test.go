// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package packages // slithub: 0016

import (
	"strings"
	"testing"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/cache"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/sealed"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKeyPairSealed(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.CacheService.TTL, time.Hour)()
	require.NoError(t, cache.Init())
	ctx := t.Context()
	generated := 0
	pair := func() (string, string, error) {
		return GetOrCreateKeyPair(ctx, 2, "debian.key.private", "debian.key.public", func() (string, string, error) {
			generated++
			return "private-mark", "public-mark", nil
		})
	}
	row := func() string {
		var v string
		has, err := db.GetEngine(ctx).SQL("SELECT setting_value FROM user_setting WHERE user_id = 2 AND setting_key = ?", "debian.key.private").Get(&v)
		require.NoError(t, err)
		require.True(t, has)
		return v
	}
	for range 2 {
		priv, pub, err := pair()
		require.NoError(t, err)
		assert.Equal(t, []string{"private-mark", "public-mark"}, []string{priv, pub})
	}
	assert.Equal(t, 1, generated)
	stored := row()
	assert.True(t, strings.HasPrefix(stored, sealed.Prefix))
	assert.NotContains(t, stored, "private-mark")

	// a clear value that the cache kept from before the upgrade does not come back
	require.NoError(t, user_model.SetUserSetting(ctx, 2, "debian.key.private", "private-mark"))
	cached, err := user_model.GetSetting(ctx, 2, "debian.key.private")
	require.NoError(t, err)
	require.Equal(t, "private-mark", cached)
	_, err = db.GetEngine(ctx).Exec("UPDATE user_setting SET setting_value = ? WHERE user_id = 2 AND setting_key = ?", stored, "debian.key.private")
	require.NoError(t, err)
	priv, _, err := pair()
	require.NoError(t, err)
	assert.Equal(t, "private-mark", priv)

	defer test.MockVariableValue(&setting.SecretKey, "another-key")()
	_, _, err = pair()
	require.Error(t, err, "a key that cannot be read is not replaced")
	assert.Equal(t, 1, generated)
	assert.Equal(t, stored, row())
}
