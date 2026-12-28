// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package private // slithub: BR-MIG-01-007

import (
	"net/http"
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-MIG-01-007: the pre-receive hook refuses every push while the repository is being created.
func TestPreReceiveRefusesWhileCreated(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	const text = "Repository is being created, you could retry after it finished"
	zero, a := "0000000000000000000000000000000000000000", "205ac761f3326a7ebe416e8673760016450b5cec"
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})
	setStatus := func(status repo_model.RepositoryStatus) {
		repo.Status = status
		require.NoError(t, repo_model.UpdateRepositoryColsNoAutoTime(t.Context(), repo, "status"))
	}
	setStatus(repo_model.RepositoryBeingMigrated)
	code, body := hookPreReceive(t, zero, a, "refs/heads/x23c")
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, body, text)

	setStatus(repo_model.RepositoryReady)
	_, body = hookPreReceive(t, zero, a, "refs/heads/x23c")
	assert.NotContains(t, body, text)
}
