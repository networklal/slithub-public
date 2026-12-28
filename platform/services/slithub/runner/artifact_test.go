// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/storage"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLimitChunkReader(t *testing.T) {
	b, err := io.ReadAll(LimitChunkReader(strings.NewReader("abcdef"), 3))
	require.NoError(t, err)
	assert.Equal(t, "abcd", string(b), "one byte past the declared size")
	b, err = io.ReadAll(LimitChunkReader(strings.NewReader("abcdef"), -1))
	require.NoError(t, err)
	assert.Equal(t, "abcdef", string(b))
}

func artifactLimit(t *testing.T, mb int64) {
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsMaxArtifactMB, Value: mb}})
}

func TestCheckArtifactOrDrop(t *testing.T) {
	artifactLimit(t, 1)
	st, err := storage.NewLocalStorage(t.Context(), &setting.Storage{Path: t.TempDir()})
	require.NoError(t, err)
	paths := []string{"tmp/a.chunk", "tmp/b.chunk"}
	for _, p := range paths {
		_, err := st.Save(p, bytes.NewReader([]byte("x")), 1)
		require.NoError(t, err)
	}
	require.NoError(t, CheckArtifactOrDrop(st, 1024, len(paths), func(i int) string { return paths[i] }))
	err = CheckArtifactOrDrop(st, 2*mib, len(paths), func(i int) string { return paths[i] })
	assert.ErrorContains(t, err, "rule actions.max_artifact_mb")
	for _, p := range paths {
		_, err := st.Stat(p)
		assert.Error(t, err, p)
	}
}

func TestCheckArtifactParts(t *testing.T) {
	artifactLimit(t, 1)
	st, err := storage.NewLocalStorage(t.Context(), &setting.Storage{Path: t.TempDir()})
	require.NoError(t, err)
	part := bytes.Repeat([]byte("x"), 600*1024)
	_, err = st.Save("tmp/block-1-3-a", bytes.NewReader(part), int64(len(part)))
	require.NoError(t, err)
	_, err = st.Save("tmp/block-1-34-a", bytes.NewReader(part), int64(len(part)))
	require.NoError(t, err)
	assert.NoError(t, CheckArtifactParts(st, "tmp", "block-1-3-", "", 300*1024), "artifact 34 is not summed")
	assert.ErrorContains(t, CheckArtifactParts(st, "tmp", "block-1-3-", "", 600*1024), "rule actions.max_artifact_mb")
	assert.NoError(t, CheckArtifactParts(st, "tmp", "block-1-3-", "block-1-3-a", 600*1024), "a replaced part is not summed")
	assert.ErrorIs(t, CheckArtifactParts(st, "tmp", "block-1-3-", "", -1), ErrArtifactLength)
}

func TestLimitBlocklist(t *testing.T) {
	b, err := io.ReadAll(LimitBlocklist(bytes.NewReader(make([]byte, maxBlocklistBytes+10))))
	require.NoError(t, err)
	assert.Len(t, b, maxBlocklistBytes+1, "one byte past the cap")
	require.NoError(t, CheckBlocklistSize(maxBlocklistBytes))
	err = CheckBlocklistSize(int64(len(b)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rule blocklist")
}

// TestSaveBlocklistKeepsEarlier (X12-14, BR-PLANS-06-015): a blocklist over the cap leaves the earlier one in place and
// no temporary object behind.
func TestSaveBlocklistKeepsEarlier(t *testing.T) {
	st, err := storage.NewLocalStorage(t.Context(), &setting.Storage{Path: t.TempDir()})
	require.NoError(t, err)
	name := "tmp/1-1-blocklist"
	first := []byte("<BlockList><Latest>a</Latest></BlockList>")
	n, err := SaveBlocklist(st, name, bytes.NewReader(first))
	require.NoError(t, err)
	require.NoError(t, CheckBlocklistSize(n))
	n, err = SaveBlocklist(st, name, bytes.NewReader(bytes.Repeat([]byte("x"), maxBlocklistBytes+10)))
	require.NoError(t, err)
	assert.Error(t, CheckBlocklistSize(n))
	f, err := st.Open(name)
	require.NoError(t, err)
	got, err := io.ReadAll(f)
	require.NoError(t, f.Close())
	require.NoError(t, err)
	assert.Equal(t, first, got)
	_, err = st.Stat(name + ".slithub-new")
	assert.Error(t, err)
}

// TestSaveBlocklistParallel: two parallel saves under one name leave one of the two bodies whole and no temporary
// object (X13-07, BR-PLANS-06-015).
func TestSaveBlocklistParallel(t *testing.T) {
	st, err := storage.NewLocalStorage(t.Context(), &setting.Storage{Path: t.TempDir()})
	require.NoError(t, err)
	name := "tmp/1-1-blocklist"
	bodies := [][]byte{
		[]byte("<BlockList><Latest>" + strings.Repeat("a", 4096) + "</Latest></BlockList>"),
		[]byte("<BlockList><Latest>" + strings.Repeat("b", 8192) + "</Latest></BlockList>"),
	}
	var wg sync.WaitGroup
	for _, b := range bodies {
		wg.Go(func() {
			_, err := SaveBlocklist(st, name, bytes.NewReader(b))
			assert.NoError(t, err)
		})
	}
	wg.Wait()
	f, err := st.Open(name)
	require.NoError(t, err)
	got, err := io.ReadAll(f)
	require.NoError(t, f.Close())
	require.NoError(t, err)
	assert.True(t, bytes.Equal(got, bodies[0]) || bytes.Equal(got, bodies[1]), "blocklist is one of the two bodies")
	require.NoError(t, st.IterateObjects("tmp", func(p string, _ storage.Object) error {
		assert.NotContains(t, p, ".slithub-new", "temporary object left")
		return nil
	}))
}
