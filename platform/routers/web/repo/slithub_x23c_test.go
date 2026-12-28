// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-MIG-01-007

import (
	"net/http"
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-MIG-01-007: no push over HTTPS reaches a repository while it is being created.
func TestPushRefusedWhileCreated(t *testing.T) {
	unittest.PrepareTestEnv(t)
	defer test.MockVariableValue(&git.DefaultFeatures().SupportProcReceive, true)()
	const text = "Repository is being created, you could retry after it finished"
	setStatus := func(id int64, status repo_model.RepositoryStatus) {
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})
		repo.Status = status
		require.NoError(t, repo_model.UpdateRepositoryColsNoAutoTime(t.Context(), repo, "status"))
	}
	setStatus(1, repo_model.RepositoryBeingMigrated)
	setStatus(2, repo_model.RepositoryBeingMigrated)

	for _, doer := range []int64{2, 4} { // owner, and a user with read only
		for name, resp := range map[string]func() (int, string){
			"info/refs": func() (int, string) {
				r := gitGet(t, GetInfoRefs, 2, doer, "repo1", "?service=git-receive-pack", "")
				return r.Code, r.Body.String()
			},
			"receive-pack": func() (int, string) {
				r := gitGet(t, ServiceReceivePack, 2, doer, "repo1", "", "")
				return r.Code, r.Body.String()
			},
		} {
			code, body := resp()
			assert.Equal(t, http.StatusForbidden, code, "%s doer %d", name, doer)
			assert.Contains(t, body, text, "%s doer %d", name, doer)
		}
		assert.Equal(t, http.StatusOK, gitGet(t, GetInfoRefs, 2, doer, "repo1", "?service=git-upload-pack", "").Code, "fetch, doer %d", doer)
	}

	private := gitGet(t, GetInfoRefs, 2, 0, "repo2", "?service=git-receive-pack", "")
	assert.Equal(t, http.StatusUnauthorized, private.Code)
	assert.NotContains(t, private.Body.String(), text)

	setStatus(1, repo_model.RepositoryReady)
	assert.Equal(t, http.StatusOK, gitGet(t, GetInfoRefs, 2, 2, "repo1", "?service=git-receive-pack", "").Code)
}
