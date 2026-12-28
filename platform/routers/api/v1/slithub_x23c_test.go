// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package v1 // slithub: BR-MIG-01-007

import (
	"net/http"
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
)

// BR-MIG-01-007: no write over REST reaches a repository while it is being created.
func TestWritesRefusedWhileCreated(t *testing.T) {
	unittest.PrepareTestEnv(t)
	run := func(gate func(*context.APIContext), method string, status repo_model.RepositoryStatus) int {
		ctx, resp := contexttest.MockAPIContext(t, "user2/repo1")
		contexttest.LoadRepo(t, ctx, 1)
		ctx.Req.Method = method
		ctx.Repo.Repository.Status = status
		gate(ctx)
		if !ctx.Written() {
			return 0
		}
		return resp.Code
	}
	for name, gate := range map[string]func(*context.APIContext){"mustEnableEditor": mustEnableEditor, "mustNotBeArchived": mustNotBeArchived} {
		assert.Equal(t, http.StatusLocked, run(gate, http.MethodPost, repo_model.RepositoryBeingMigrated), name)
		assert.Zero(t, run(gate, http.MethodPost, repo_model.RepositoryReady), name)
	}
	assert.Zero(t, run(mustNotBeArchived, http.MethodGet, repo_model.RepositoryBeingMigrated))
}
