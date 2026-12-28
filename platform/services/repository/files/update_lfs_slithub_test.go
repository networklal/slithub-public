// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package files

import (
	"bytes"
	"io"
	"strings"
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestWriteRepoObjectLFSDisabled: an LFS path of a repository with LFS off is stored as a plain blob.
func TestWriteRepoObjectLFSDisabled(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.LFS.StartServer, true)()
	defer registry.Replace(nil)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	upload, err := NewTemporaryUploadRepository(repo)
	require.NoError(t, err)
	defer upload.Close()
	require.NoError(t, upload.Clone(ctx, repo.DefaultBranch, true))
	require.NoError(t, upload.SetDefaultIndex(ctx))
	attrs, err := upload.HashObjectAndWrite(ctx, strings.NewReader("*.bin filter=lfs diff=lfs merge=lfs -text\n"))
	require.NoError(t, err)
	require.NoError(t, upload.AddObjectToIndex(ctx, "100644", attrs, ".gitattributes"))

	write := func() *writeRepoObjectRet {
		ret, err := writeRepoObjectForModify(ctx, upload, &ChangeRepoFile{
			ContentReader: bytes.NewReader([]byte("content")), Options: &RepoFileOptions{treePath: "x.bin"},
		})
		require.NoError(t, err)
		return ret
	}
	assert.NotEmpty(t, write().LfsPointer.Oid, "LFS on: a pointer")
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: repo.ID, Key: registry.KeyLFSEnabled, Value: false}})
	ret := write()
	assert.Empty(t, ret.LfsPointer.Oid)
	assert.Nil(t, ret.LfsContent)
	obj, err := upload.HashObjectAndWrite(ctx, io.LimitReader(strings.NewReader("content"), 7))
	require.NoError(t, err)
	assert.Equal(t, obj, ret.ObjectHash)
}
