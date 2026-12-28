// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func dirs(t *testing.T, vol string, names ...string) {
	for _, n := range names {
		require.NoError(t, os.MkdirAll(filepath.Join(vol, n), 0o700))
	}
}

func exists(vol, name string) bool {
	_, err := os.Stat(filepath.Join(vol, name))
	return err == nil
}

func TestPruneRemovesOlderKeepsNewer(t *testing.T) {
	vol := prepare(t)
	setVolume(t, vol)
	require.NoError(t, SetConfig(t.Context(), reload(t, 1), Input{KeepTime: ptr("1d")}))
	now := time.Now()
	old, fresh := snapshotName(now.Add(-49*time.Hour)), snapshotName(now.Add(-time.Hour))
	dirs(t, vol, "20200101-000000", old, fresh)
	require.NoError(t, Prune(t.Context(), reload(t, 1), now))
	assert.False(t, exists(vol, "20200101-000000"))
	assert.False(t, exists(vol, old))
	assert.True(t, exists(vol, fresh))
	assert.Len(t, events(t, ActionDelete), 2)
}

func TestPruneIgnoresOtherNames(t *testing.T) {
	vol := prepare(t)
	setVolume(t, vol)
	dirs(t, vol, "keep-me", "2020-01-01", ".20200101-000000.partial", "202001010-000000")
	require.NoError(t, os.WriteFile(filepath.Join(vol, "20200101-000001"), []byte("a file"), 0o600))
	require.NoError(t, Prune(t.Context(), reload(t, 1), time.Now()))
	for _, n := range []string{"keep-me", "2020-01-01", ".20200101-000000.partial", "202001010-000000", "20200101-000001"} {
		assert.True(t, exists(vol, n), n)
	}
}
