// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"os"
	"path/filepath"
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBackupEntriesValidate(t *testing.T) {
	defer test.MockVariableValue(&setting.AppDataPath, "/data/gitea")()
	defer test.MockVariableValue(&setting.RepoRootPath, "/data/git/repositories")()
	valid := func(key, v string) error {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.True(t, e.AdminOnly)
		assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
		_, err := Validate(e, ScopeInstance, v)
		return err
	}
	for _, v := range []string{"", "/data/gitea/backups", "/backups", "/proc/nonexistent/backup"} {
		assert.NoError(t, valid(KeyBackupVolumePath, v), v)
	}
	for _, v := range []string{"backups", "/", "/data/gitea", "/data", "/data/git/repositories/x"} {
		assert.ErrorContains(t, valid(KeyBackupVolumePath, v), "rule volume", v)
	}
	for _, v := range []string{"", "@daily", "@every 10s", "0 3 * * *"} {
		assert.NoError(t, valid(KeyBackupSchedule, v), v)
	}
	assert.ErrorContains(t, valid(KeyBackupSchedule, "every day"), "rule cron")
	for _, v := range []string{"1d", "36h", "7d"} {
		assert.NoError(t, valid(KeyBackupKeepTime, v), v)
	}
	for _, v := range []string{"30m", "x", "", "0d"} {
		assert.ErrorContains(t, valid(KeyBackupKeepTime, v), "rule keep_time", v)
	}
	e, _ := Lookup(KeyBackupKeepTime)
	assert.Equal(t, "7d", e.Default())
}

// TestBackupVolumeRefusesServedAndStoragePaths: X15-02 (D-139, BR-ADMIN-06-007).
func TestBackupVolumeRefusesServedAndStoragePaths(t *testing.T) {
	base := t.TempDir()
	dir := func(name string) string {
		p := filepath.Join(base, name)
		require.NoError(t, os.MkdirAll(p, 0o755))
		return p
	}
	data, repos, custom, static, logs := dir("data"), dir("repos"), dir("custom"), dir("static"), dir("log")
	dir("custom/public")
	dir("static/public")
	local := func(name string) *setting.Storage {
		return &setting.Storage{Type: setting.LocalStorageType, Path: dir(name)}
	}
	defer test.MockVariableValue(&setting.AppDataPath, data)()
	defer test.MockVariableValue(&setting.RepoRootPath, repos)()
	defer test.MockVariableValue(&setting.CustomPath, custom)()
	defer test.MockVariableValue(&setting.StaticRootPath, static)()
	defer test.MockVariableValue(&setting.Log.RootPath, logs)()
	defer test.MockVariableValue(&setting.LFS.Storage, local("lfs"))()
	defer test.MockVariableValue(&setting.Attachment.Storage, local("attachments"))()
	defer test.MockVariableValue(&setting.Packages.Storage, local("packages"))()
	defer test.MockVariableValue(&setting.Avatar.Storage, local("avatars"))()
	defer test.MockVariableValue(&setting.RepoAvatar.Storage, local("repo-avatars"))()
	defer test.MockVariableValue(&setting.RepoArchive.Storage, local("archives"))()
	defer test.MockVariableValue(&setting.Actions.LogStorage, local("actions_log"))()
	defer test.MockVariableValue(&setting.Actions.ArtifactStorage, local("actions_artifacts"))()

	roots := []string{
		filepath.Join(custom, "public"), filepath.Join(static, "public"), logs,
		filepath.Join(base, "lfs"), filepath.Join(base, "attachments"), filepath.Join(base, "packages"),
		filepath.Join(base, "avatars"), filepath.Join(base, "repo-avatars"), filepath.Join(base, "archives"),
		filepath.Join(base, "actions_log"), filepath.Join(base, "actions_artifacts"),
	}
	for _, r := range roots {
		assert.ErrorContains(t, checkBackupVolume(r), "stores data in", r)
		assert.ErrorContains(t, checkBackupVolume(filepath.Join(r, "x15", "snap")), "stores data in", r)
	}
	unrelated := dir("elsewhere")
	for _, v := range []string{base + "/x/../y", unrelated + "//x", unrelated + "/x/"} {
		assert.ErrorContains(t, checkBackupVolume(v), "clean absolute path", v)
	}
	for _, v := range []string{"", filepath.Join(data, "backups"), unrelated, filepath.Join(unrelated, "new")} {
		assert.NoError(t, checkBackupVolume(v), v)
	}

	// Symlinks: into CustomPath/public, to AppDataPath, into RepoRootPath.
	link := func(target, name string) string {
		p := filepath.Join(base, name)
		if err := os.Symlink(target, p); err != nil {
			t.Skipf("symlink not available: %v", err)
		}
		return p
	}
	pub := link(filepath.Join(custom, "public"), "pub-link")
	assert.ErrorContains(t, checkBackupVolume(filepath.Join(pub, "not", "yet")), "public assets")
	assert.ErrorContains(t, checkBackupVolume(link(data, "data-link")), "rule volume")
	assert.ErrorContains(t, checkBackupVolume(filepath.Join(link(repos, "repo-link"), "x")), "rule volume")

	// A nil, a non-local and a relative-root storage are skipped.
	defer test.MockVariableValue(&setting.LFS.Storage, nil)()
	defer test.MockVariableValue(&setting.Attachment.Storage, &setting.Storage{Type: setting.MinioStorageType, Path: unrelated})()
	defer test.MockVariableValue(&setting.Packages.Storage, &setting.Storage{Type: setting.LocalStorageType, Path: "relative/dir"})()
	assert.NoError(t, checkBackupVolume(filepath.Join(unrelated, "new")))
	assert.NoError(t, checkBackupVolume(filepath.Join(base, "lfs", "now-free")))
}

func TestParseBackupKeepTimeBound(t *testing.T) {
	for _, s := range []string{"7d", "36h", "106751d"} {
		d, err := ParseBackupKeepTime(s)
		require.NoError(t, err, s)
		assert.Positive(t, d, s)
	}
	assert.EqualValues(t, 106751, maxBackupKeepDays)
	for _, s := range []string{"106752d", "200000d", "213505d", "59m"} {
		_, err := ParseBackupKeepTime(s)
		assert.Error(t, err, s)
		assert.ErrorContains(t, checkBackupKeepTime(s), "rule keep_time", s)
	}
}
