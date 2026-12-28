// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mirror

import (
	"path/filepath"
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// adding an ssh mirror to a repository with a wiki connects nowhere: no probe, no wiki remote
func TestAddSSHPushMirrorRemoteSkipsWiki(t *testing.T) {
	unittest.PrepareTestEnv(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	require.NoError(t, repo.LoadOwner(t.Context()))
	m := &repo_model.PushMirror{RepoID: repo.ID, Repo: repo, RemoteName: "ssh_mirror"}
	// any git command against the remote would run ssh: this one leaves a marker
	marker := filepath.Join(t.TempDir(), "ssh-ran")
	t.Setenv("GIT_SSH_COMMAND", "touch '"+filepath.ToSlash(marker)+"'; exit 1;")
	require.NoError(t, AddPushMirrorRemote(t.Context(), m, "ssh://git@192.0.2.1:22/a/b.git"))
	_, err := git.ParseRemoteAddressURL(t.Context(), repo.CodeStorageRepo(), m.RemoteName)
	require.NoError(t, err)
	_, err = git.ParseRemoteAddressURL(t.Context(), repo.WikiStorageRepo(), m.RemoteName)
	assert.Error(t, err)
	assert.NoFileExists(t, marker)
}
