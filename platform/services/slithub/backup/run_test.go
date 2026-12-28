// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	backup_model "gitea.dev/models/slithub/backup"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStartSkipsWhileRunning(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := reload(t, 1)
	r, err := begin(ctx, admin, backup_model.TriggerConsole, time.Now())
	require.NoError(t, err)
	s, err := begin(ctx, admin, backup_model.TriggerAPI, time.Now())
	assert.True(t, IsSkipped(err))
	assert.ErrorContains(t, err, "backup: rule running")
	require.NotNil(t, s)
	assert.Equal(t, backup_model.StatusSkipped, s.Status)
	assert.NotContains(t, s.Error, "running")
	assert.Contains(t, s.Error, "skipped")
	cur, has, err := backup_model.Running(ctx)
	require.NoError(t, err)
	require.True(t, has)
	assert.Equal(t, r.ID, cur.ID)
	assert.Len(t, events(t, ActionRun), 2)
}

func TestFailedRunRecordsError(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := reload(t, 1)
	setVolume(t, "/proc/nonexistent/backup")
	r, err := begin(ctx, admin, backup_model.TriggerConsole, time.Now())
	require.NoError(t, err)
	execute(ctx, r, admin)
	list, err := backup_model.List(ctx, 1, 1)
	require.NoError(t, err)
	assert.Equal(t, backup_model.StatusFailed, list[0].Status)
	assert.Contains(t, list[0].Error, "no such file")
	assert.Nil(t, list[0].RunningSlot)
}

// run makes one snapshot in volume and returns its directory.
func run(t *testing.T, volume string, at time.Time) string {
	ctx := t.Context()
	setVolume(t, volume)
	r, err := begin(ctx, reload(t, 1), backup_model.TriggerConsole, at)
	require.NoError(t, err)
	execute(ctx, r, reload(t, 1))
	list, err := backup_model.List(ctx, 1, 1)
	require.NoError(t, err)
	got := list[0]
	require.Equal(t, r.ID, got.ID)
	require.Equal(t, backup_model.StatusSuccess, got.Status, got.Error)
	assert.Positive(t, got.Size)
	assert.Len(t, got.ManifestSHA256, 64)
	return filepath.Join(volume, got.Snapshot)
}

func readManifest(t *testing.T, dir string) (*Manifest, []byte) {
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	require.NoError(t, err)
	var m Manifest
	require.NoError(t, json.Unmarshal(data, &m))
	return &m, data
}

func TestSnapshotLayoutMatchesLayout(t *testing.T) {
	vol := prepare(t)
	snap := run(t, vol, time.Now())
	assert.Regexp(t, `^\d{8}-\d{6}$`, filepath.Base(snap))
	top := map[string]bool{}
	for _, l := range Layout {
		top[strings.SplitN(l.Path, "/", 2)[0]] = true
	}
	entries, err := os.ReadDir(snap)
	require.NoError(t, err)
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name()] = true
		assert.True(t, top[e.Name()], "%s is not in the documented layout", e.Name())
	}
	for _, n := range []string{"manifest.json", "database", "repos", "config", "data", "attachments", "packages", "artifacts"} {
		assert.True(t, names[n], n)
	}
	_, err = os.Stat(filepath.Join(snap, "repos", "u", "r.git.empty"))
	require.NoError(t, err)
	_, err = os.Stat(filepath.Join(snap, "data", "ssh", "key"))
	require.NoError(t, err)
	partials, _ := filepath.Glob(filepath.Join(vol, ".*.partial"))
	assert.Empty(t, partials)
}

func TestSnapshotFileModes(t *testing.T) {
	vol := prepare(t)
	snap := run(t, vol, time.Now())
	require.NoError(t, filepath.WalkDir(snap, func(p string, d fs.DirEntry, err error) error {
		require.NoError(t, err)
		info, err := d.Info()
		require.NoError(t, err)
		if d.IsDir() {
			assert.Equal(t, fs.FileMode(0o700), info.Mode().Perm(), p)
		} else {
			assert.Equal(t, fs.FileMode(0o600), info.Mode().Perm(), p)
		}
		return nil
	}))
}

func TestManifestChecksumsAndSecrets(t *testing.T) {
	vol := prepare(t)
	snap := run(t, vol, time.Now())
	m, raw := readManifest(t, snap)
	assert.Equal(t, 1, m.Format)
	assert.NotContains(t, string(raw), "s3cr3t-value")
	keys := map[string]string{}
	for _, s := range m.SecretsSources {
		keys[s.Key] = s.Source
	}
	assert.Contains(t, keys, "SECRET_KEY")
	assert.Contains(t, keys, "SLITHUB_GITHUB_OAUTH_CLIENT_SECRET")
	states := map[string]string{}
	for _, d := range m.DataTypes {
		states[d.Name] = d.State
	}
	assert.Equal(t, StateNotPresent, states["static_sites"])
	assert.Equal(t, StateIncluded, states["database"])
	assert.Equal(t, StateIncluded, states["repositories"])
	require.NoError(t, check(m, snap))
	paths := map[string]bool{}
	for _, f := range m.Files {
		paths[f.Path] = true
	}
	assert.True(t, paths["config/app.ini"])
	assert.True(t, paths["database/gitea-db.sql"])
}

func TestUnchangedFilesHardLinked(t *testing.T) {
	vol := prepare(t)
	now := time.Now()
	a := run(t, vol, now.Add(-time.Hour))
	b := run(t, vol, now)
	ia, err := os.Stat(filepath.Join(a, "data", "ssh", "key"))
	require.NoError(t, err)
	ib, err := os.Stat(filepath.Join(b, "data", "ssh", "key"))
	require.NoError(t, err)
	assert.True(t, os.SameFile(ia, ib))
}

func TestExecuteRecoversPanic(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := reload(t, 1)
	defer test.MockVariableValue(&snapshotFn, func(context.Context, *backup_model.Run, string) error { panic("boom") })()
	r, err := begin(ctx, admin, backup_model.TriggerConsole, time.Now())
	require.NoError(t, err)
	execute(ctx, r, admin)
	_, has, err := backup_model.Running(ctx)
	require.NoError(t, err)
	assert.False(t, has)
	list, err := backup_model.List(ctx, 1, 1)
	require.NoError(t, err)
	assert.Equal(t, backup_model.StatusFailed, list[0].Status)
	assert.True(t, strings.HasPrefix(list[0].Error, "panic:"), list[0].Error)
}

func TestFinishFreesSlotAfterError(t *testing.T) {
	vol := prepare(t)
	ctx := t.Context()
	admin := reload(t, 1)
	setVolume(t, vol)
	calls := 0
	defer test.MockVariableValue(&finishFn, func(context.Context, *backup_model.Run) error {
		calls++
		return errors.New("db gone")
	})()
	r, err := begin(ctx, admin, backup_model.TriggerConsole, time.Now())
	require.NoError(t, err)
	execute(ctx, r, admin)
	assert.Equal(t, 2, calls)
	_, has, err := backup_model.Running(ctx)
	require.NoError(t, err)
	assert.False(t, has)
	list, err := backup_model.List(ctx, 1, 1)
	require.NoError(t, err)
	assert.Equal(t, backup_model.StatusFailed, list[0].Status)
	assert.Equal(t, "finish: db gone", list[0].Error)
	next, err := begin(ctx, admin, backup_model.TriggerConsole, time.Now())
	require.NoError(t, err)
	assert.Equal(t, backup_model.StatusRunning, next.Status)
}

func TestRunCommandRefusesLongPath(t *testing.T) {
	prepare(t)
	before, err := backup_model.Count(t.Context())
	require.NoError(t, err)
	f := filepath.Join(t.TempDir(), strings.Repeat("a", 300)+".zip")
	err = RunCommand(t.Context(), f, &bytes.Buffer{})
	e, ok := AsError(err)
	require.True(t, ok, "%v", err)
	assert.Equal(t, "file", e.Rule)
	after, err := backup_model.Count(t.Context())
	require.NoError(t, err)
	assert.Equal(t, before, after)
}

func TestWriteLeavesVolumeOutOfCustom(t *testing.T) {
	prepare(t)
	require.False(t, registry.Within(setting.AppDataPath, setting.CustomPath))
	vol := filepath.Join(setting.CustomPath, "backups")
	now := time.Now()
	run(t, vol, now.Add(-time.Hour))
	snap := run(t, vol, now)
	m, _ := readManifest(t, snap)
	require.NotEmpty(t, m.Files)
	for _, f := range m.Files {
		assert.False(t, strings.HasPrefix(f.Path, "custom/backups/"), f.Path)
	}
}
