// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner // slithub: NFR-017

import (
	"context"
	"testing"

	runnerv1 "gitea.dev/actionslib/runner/v1"
	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSlithubHeldFetchKeepsVersion (A-421 findings 32 and 39): a held runner gets its own tasks version back, so
// it asks the queue again on its next poll.
func TestSlithubHeldFetchKeepsVersion(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsRunnerRegistrationEnabled, Value: false}})
	t.Cleanup(func() { registry.Replace(nil) }) // A-88

	runner := &actions_model.ActionRunner{Name: "x20c-runner", AgentLabels: []string{"ubuntu-latest"}}
	runner.GenerateAndFillToken()
	require.NoError(t, db.Insert(t.Context(), runner))
	require.NoError(t, actions_model.IncreaseTaskVersion(t.Context(), 0, 0))
	latest, err := actions_model.GetTasksVersionByScope(t.Context(), 0, 0)
	require.NoError(t, err)

	ctx := context.WithValue(t.Context(), runnerCtxKey{}, runner)
	res, err := (&Service{}).FetchTask(ctx, connect.NewRequest(&runnerv1.FetchTaskRequest{TasksVersion: latest - 1}))
	require.NoError(t, err)
	assert.Nil(t, res.Msg.Task)
	assert.Equal(t, latest-1, res.Msg.TasksVersion)
}
