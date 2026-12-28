// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"archive/zip"
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gitea.dev/models/db"
	adminmode_model "gitea.dev/models/slithub/adminmode"
	backup_model "gitea.dev/models/slithub/backup"
	"gitea.dev/models/slithub/migrations"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func goodManifest() *Manifest {
	return &Manifest{
		Format: manifestFormat, AppVersion: setting.AppVer, SlithubSchema: migrations.ExpectedVersion(),
		DatabaseType: string(setting.Database.Type), Storage: map[string]string{},
	}
}

// snapshotDir writes m and the given files into a new directory.
func snapshotDir(t *testing.T, m *Manifest, files map[string]string) string {
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	}
	data, err := json.Marshal(m)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0o600))
	return dir
}

func restoreErr(t *testing.T, src string) error {
	return Restore(t.Context(), src, false, &bytes.Buffer{})
}

func TestRestoreRefusesOtherVersion(t *testing.T) {
	prepare(t)
	m := goodManifest()
	m.AppVersion = "0.0.1-other"
	assert.ErrorContains(t, restoreErr(t, snapshotDir(t, m, nil)), "restore: rule version")
	m = goodManifest()
	m.SlithubSchema++
	assert.ErrorContains(t, restoreErr(t, snapshotDir(t, m, nil)), "restore: rule version")
}

func TestRestoreRefusesNonEmptyTarget(t *testing.T) {
	prepare(t)
	err := restoreErr(t, snapshotDir(t, goodManifest(), nil))
	assert.ErrorContains(t, err, "restore: rule target")
	assert.ErrorContains(t, err, "--force")
}

func TestRestoreRefusesExternalStorage(t *testing.T) {
	prepare(t)
	m := goodManifest()
	m.Storage["lfs"] = "minio"
	m.DataTypes = []DataType{{Name: "lfs", Path: "lfs/", State: StateExternal}}
	err := restoreErr(t, snapshotDir(t, m, nil))
	assert.ErrorContains(t, err, "restore: rule storage")
	assert.ErrorContains(t, err, "minio")
}

func TestRestoreRefusesChecksumMismatch(t *testing.T) {
	prepare(t)
	m := goodManifest()
	m.Files = []FileEntry{{Path: "data/x", Size: 1, SHA256: "00"}}
	assert.ErrorContains(t, restoreErr(t, snapshotDir(t, m, map[string]string{"data/x": "y"})), "restore: rule checksum: data/x")
}

func TestRestoreRefusesPathOutsideArchive(t *testing.T) {
	prepare(t)
	f := filepath.Join(t.TempDir(), "a.zip")
	write := func(names ...string) {
		out, err := os.Create(f)
		require.NoError(t, err)
		zw := zip.NewWriter(out)
		data, _ := json.Marshal(goodManifest())
		w, _ := zw.Create("manifest.json")
		_, _ = w.Write(data)
		for _, n := range names {
			w, err := zw.Create(n)
			require.NoError(t, err)
			_, _ = w.Write([]byte("x"))
		}
		require.NoError(t, zw.Close())
		require.NoError(t, out.Close())
	}
	write("../evil")
	assert.ErrorContains(t, restoreErr(t, f), "restore: rule archive: entry ../evil")
	write("data/not-listed")
	assert.ErrorContains(t, restoreErr(t, f), "restore: rule archive: entry data/not-listed")
	write()
	assert.ErrorContains(t, restoreErr(t, f), "restore: rule target") // a well-formed archive passes to the target check
}

func TestCommandArchiveRestoresChecks(t *testing.T) {
	vol := prepare(t)
	setVolume(t, vol)
	f := filepath.Join(t.TempDir(), "b.zip")
	out := &bytes.Buffer{}
	require.NoError(t, RunCommand(t.Context(), f, out))
	assert.Contains(t, out.String(), "data type static_sites: not present on this platform")
	assert.Contains(t, out.String(), "configuration file: app.ini -> config/app.ini")
	assert.Contains(t, out.String(), "secrets source: [security] SECRET_KEY")
	assert.NotContains(t, out.String(), "s3cr3t-value")
	st, err := os.Stat(f)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	assert.ErrorContains(t, RunCommand(t.Context(), f, out), "backup: rule file")
	// the archive passes every archive check and stops at the non-empty target
	assert.ErrorContains(t, restoreErr(t, f), "restore: rule target")
}

// copyDir copies the regular files below src to dst.
func copyDir(t *testing.T, src, dst string) {
	require.NoError(t, filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		require.NoError(t, err)
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		data, err := os.ReadFile(p)
		require.NoError(t, err)
		return os.WriteFile(target, data, 0o600)
	}))
}

// localStores points every local storage of the restore at a directory below root, so a forced restore empties
// only test directories.
func localStores(t *testing.T, root string) {
	for _, st := range stores {
		if c := st.cfg(); c != nil && storageType(c) == string(setting.LocalStorageType) {
			t.Cleanup(test.MockVariableValue(&c.Path, filepath.Join(root, "storage", st.dir)))
		}
	}
}

// importCtx lets the dump statements of a forced restore pass the SQL check of the unit-test fixtures hook, which
// does not know the comment line xorm writes at the top of a dump.
func importCtx(t *testing.T) context.Context {
	return context.WithValue(t.Context(), db.ContextKeyTestFixtures, true)
}

func tableCount(t *testing.T) int {
	names, err := backup_model.TableNames(t.Context())
	require.NoError(t, err)
	return len(names)
}

// BR-ADMIN-06-011 #2 restore --force from a snapshot on the default volume keeps the volume (X16f 4.3).
func TestRestoreForceKeepsVolumeAndSource(t *testing.T) {
	prepare(t)
	localStores(t, t.TempDir())
	vol := filepath.Join(setting.AppDataPath, "backups")
	snap := run(t, vol, time.Now())
	other := filepath.Join(vol, "20200101-000000")
	copyDir(t, snap, other)
	out := &bytes.Buffer{}
	require.NoError(t, Restore(importCtx(t), snap, true, out))
	for _, d := range []string{snap, other} {
		_, err := os.Stat(filepath.Join(d, "manifest.json"))
		assert.NoError(t, err, d)
	}
	assert.Positive(t, tableCount(t))
	_, err := os.Stat(filepath.Join(setting.AppDataPath, "ssh", "key"))
	assert.NoError(t, err, "the data directory is restored")
}

func TestRestoreRefusesSourceInWipedTree(t *testing.T) {
	prepare(t)
	localStores(t, t.TempDir())
	snap := run(t, filepath.Join(setting.AppDataPath, "backups"), time.Now())
	att := setting.Attachment.Storage.Path
	src := filepath.Join(att, "copy")
	copyDir(t, snap, src)
	before := tableCount(t)
	err := Restore(t.Context(), src, true, &bytes.Buffer{})
	assert.ErrorContains(t, err, "rule source")
	assert.ErrorContains(t, err, att)
	assert.Equal(t, before, tableCount(t))
	_, serr := os.Stat(filepath.Join(src, "manifest.json"))
	assert.NoError(t, serr)
}

func TestRestoreDirectorySourceLayout(t *testing.T) {
	prepare(t)
	localStores(t, t.TempDir())
	snap := run(t, filepath.Join(setting.AppDataPath, "backups"), time.Now())
	before := tableCount(t)
	extra := filepath.Join(snap, "data", "extra.txt")
	require.NoError(t, os.WriteFile(extra, []byte("x"), 0o600))
	err := Restore(t.Context(), snap, true, &bytes.Buffer{})
	assert.ErrorContains(t, err, "rule archive")
	assert.ErrorContains(t, err, "data/extra.txt")
	assert.Equal(t, before, tableCount(t))
	require.NoError(t, os.Remove(extra))
	link := filepath.Join(snap, "data", "l")
	if os.Symlink(os.TempDir(), link) == nil {
		err = Restore(t.Context(), snap, true, &bytes.Buffer{})
		assert.ErrorContains(t, err, "rule archive")
		assert.Equal(t, before, tableCount(t))
		require.NoError(t, os.Remove(link))
	}
	require.NoError(t, Restore(importCtx(t), snap, true, &bytes.Buffer{}))
}

func TestRestoreClearsVolumeScheduleAndSessions(t *testing.T) {
	vol := prepare(t)
	localStores(t, t.TempDir())
	ctx := t.Context()
	require.NoError(t, db.TruncateBeans(ctx, new(ssoenforce_model.Session), new(adminmode_model.AdminSession)))
	require.NoError(t, SetConfig(ctx, reload(t, 1), Input{VolumePath: ptr(vol), Schedule: ptr("@daily"), KeepTime: ptr("3d")}))
	require.NoError(t, db.Insert(ctx, &ssoenforce_model.Session{UserID: 1, SourceID: 1, ExpiresUnix: 1, CreatedUnix: 1}))
	require.NoError(t, db.Insert(ctx, &adminmode_model.AdminSession{UserID: 1, SessionID: 1, StartedUnix: 1}))
	switchOn(t) // no remote target here: the run sends nothing
	snap := run(t, vol, time.Now())
	out := &bytes.Buffer{}
	require.NoError(t, Restore(importCtx(t), snap, true, out))
	for _, key := range []string{registry.KeyBackupVolumePath, registry.KeyBackupSchedule, egress.DestBackup.Key()} {
		_, has, err := slithub_setting_model.Get(ctx, registry.ScopeInstance, 0, key)
		require.NoError(t, err)
		assert.False(t, has, key)
	}
	keep, has, err := slithub_setting_model.Get(ctx, registry.ScopeInstance, 0, registry.KeyBackupKeepTime)
	require.NoError(t, err)
	require.True(t, has)
	v, _ := keep.Decode()
	assert.Equal(t, "3d", v)
	for _, bean := range []any{new(ssoenforce_model.Session), new(adminmode_model.AdminSession)} {
		n, err := db.GetEngine(ctx).Count(bean)
		require.NoError(t, err)
		assert.Zero(t, n)
	}
	assert.Contains(t, out.String(), "restore: cleared "+registry.KeyBackupVolumePath+" (was "+vol+")")
	assert.Contains(t, out.String(), "restore: cleared "+registry.KeyBackupSchedule+" (was @daily)")
	assert.Contains(t, out.String(), "restore: cleared egress.backup_enabled (was true)")
	assert.Contains(t, out.String(), "SSO sessions and administrator sessions of the archive ended")
	evs := events(t, ActionRestore)
	require.NotEmpty(t, evs)
	assert.Contains(t, evs[len(evs)-1].Metadata, "cleared")
	assert.Contains(t, evs[len(evs)-1].Metadata, registry.KeyBackupSchedule)
	assert.Contains(t, evs[len(evs)-1].Metadata, egress.DestBackup.Key())
}
