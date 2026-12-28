// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo

import (
	"net/http"
	"testing"

	admin_model "gitea.dev/models/admin"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	slithub_limit "gitea.dev/modules/slithub/limit"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/services/contexttest"
	_ "gitea.dev/services/slithub/ratelimit" // installs the counter

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-MIG-01-013: a retry counts against the shared import limit.
func TestMigrateRetryPostLimit(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitRepoImportLimit, Value: int64(1)}})
	t.Cleanup(func() { registry.Replace(nil) })

	ctx, _ := contexttest.MockContext(t, "POST /user2/repo1/settings/migrate/retry")
	contexttest.LoadUser(t, ctx, 2)
	contexttest.LoadRepo(t, ctx, 1)
	task := &admin_model.Task{Type: structs.TaskTypeMigrateRepo, DoerID: 2, OwnerID: 2, RepoID: 1, Status: structs.TaskStatusFailed, PayloadContent: `{"GitServiceType":1}`}
	require.NoError(t, db.Insert(t.Context(), task))
	require.NoError(t, slithub_limit.CountRepo(t.Context(), 2, true)) // the one start of the window

	MigrateRetryPost(ctx)
	assert.Equal(t, http.StatusTooManyRequests, ctx.Resp.WrittenStatus())
	assert.NotEmpty(t, ctx.Resp.Header().Get("Retry-After"))
	unittest.AssertExistsAndLoadBean(t, &admin_model.Task{ID: task.ID, Status: structs.TaskStatusFailed})
}
