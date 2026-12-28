// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/storage"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// externalAttachments makes the attachment storage an object store (type minio) whose objects live in a local
// storage on a new temporary directory, and returns that store (contract S49a 6 (b)).
func externalAttachments(t *testing.T) storage.ObjectStorage {
	cfg := &setting.Storage{Type: setting.MinioStorageType, MinioConfig: setting.MinioStorageConfig{Bucket: "b49a"}}
	t.Cleanup(test.MockVariableValue(&setting.Attachment.Storage, cfg))
	return swapAttachments(t)
}

// swapAttachments points the attachment object store at a new empty local storage.
func swapAttachments(t *testing.T) storage.ObjectStorage {
	obj, err := storage.NewLocalStorage(t.Context(), &setting.Storage{Type: setting.LocalStorageType, Path: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(test.MockVariableValue(&storage.Attachments, obj))
	return obj
}

func saveObject(t *testing.T, obj storage.ObjectStorage, p, content string) {
	_, err := obj.Save(p, strings.NewReader(content), int64(len(content)))
	require.NoError(t, err)
}

func readObject(t *testing.T, obj storage.ObjectStorage, p string) string {
	f, err := obj.Open(p)
	require.NoError(t, err)
	defer f.Close()
	data, err := io.ReadAll(f)
	require.NoError(t, err)
	return string(data)
}

func stateOfType(m *Manifest, name string) string {
	for _, d := range m.DataTypes {
		if d.Name == name {
			return d.State
		}
	}
	return ""
}

func TestWriteCopiesExternalBlobs(t *testing.T) {
	vol := prepare(t)
	obj := externalAttachments(t)
	saveObject(t, obj, "ab/cd/x", "blob-x")
	snap := run(t, vol, time.Now())
	data, err := os.ReadFile(filepath.Join(snap, "attachments", "ab", "cd", "x"))
	require.NoError(t, err)
	assert.Equal(t, "blob-x", string(data))
	m, _ := readManifest(t, snap)
	assert.Equal(t, "minio", m.Storage["attachments"])
	sum := sha256.Sum256([]byte("blob-x"))
	found := false
	for _, f := range m.Files {
		if f.Path == "attachments/ab/cd/x" {
			found = f.SHA256 == hex.EncodeToString(sum[:])
		}
	}
	assert.True(t, found, "the files list holds the object with its SHA-256")
}

func TestWriteStateIncludedForExternal(t *testing.T) {
	vol := prepare(t)
	obj := externalAttachments(t)
	m, _ := readManifest(t, run(t, vol, time.Now()))
	assert.Equal(t, StateEmpty, stateOfType(m, "attachments"))
	saveObject(t, obj, "ab/cd/y", "blob-y")
	m, _ = readManifest(t, run(t, vol, time.Now().Add(time.Second)))
	assert.Equal(t, StateIncluded, stateOfType(m, "attachments"))
	for _, d := range m.DataTypes {
		assert.NotEqual(t, StateExternal, d.State, d.Name)
	}
}

func TestRestoreWritesExternalBlobs(t *testing.T) {
	vol := prepare(t)
	localStores(t, t.TempDir())
	src := externalAttachments(t)
	saveObject(t, src, "ab/cd/z", "blob-z")
	snap := run(t, vol, time.Now())
	target := swapAttachments(t)
	require.NoError(t, Restore(importCtx(t), snap, true, &bytes.Buffer{}))
	assert.Equal(t, "blob-z", readObject(t, target, "ab/cd/z"))
}

func TestRestoreRefusesNonEmptyExternalTarget(t *testing.T) {
	vol := prepare(t)
	localStores(t, t.TempDir())
	externalAttachments(t)
	snap := run(t, vol, time.Now())
	target := swapAttachments(t)
	saveObject(t, target, "ab/cd/w", "kept")
	err := Restore(importCtx(t), snap, true, &bytes.Buffer{})
	assert.ErrorContains(t, err, "restore: rule target")
	assert.ErrorContains(t, err, "already holds objects")
	assert.ErrorContains(t, err, "bucket b49a")
	assert.Positive(t, tableCount(t), "refused before any write")
	assert.Equal(t, "kept", readObject(t, target, "ab/cd/w"))
}

func TestExternalObjectKeyOutsideLayoutRefused(t *testing.T) {
	for _, k := range []string{"../x", "a/../../x", "/etc/passwd", `a\..\..\x`, ".."} {
		_, err := archiveName("attachments", k)
		assert.ErrorContains(t, err, "rule object_key", k)
	}
	for k, want := range map[string]string{"a/b.txt": "attachments/a/b.txt", "a/../b.txt": "attachments/b.txt"} {
		got, err := archiveName("attachments", k)
		require.NoError(t, err, k)
		assert.Equal(t, want, got, k)
	}
}

func TestRestoreStillRefusesNameOnlyExternalArchive(t *testing.T) {
	prepare(t)
	m := goodManifest()
	m.Storage["lfs"] = "minio"
	m.DataTypes = []DataType{{Name: "lfs", Path: "lfs/", State: StateExternal}}
	err := restoreErr(t, snapshotDir(t, m, nil))
	assert.ErrorContains(t, err, "restore: rule storage")
	assert.ErrorContains(t, err, "make a new backup")
}
