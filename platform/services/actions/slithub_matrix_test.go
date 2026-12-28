// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actions // slithub: BR-PLANS-06-010

import (
	"testing"

	actions_model "gitea.dev/models/actions"
	slithub_runner_model "gitea.dev/models/slithub/runner"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMatrixExpansionLimit: actions.max_jobs_per_run caps a deferred matrix expansion; the job fails and a
// slithub_task_stop row names the rule (contract S10 section 6 b).
func TestMatrixExpansionLimit(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsMaxJobsPerRun, Value: int64(2)}})

	job := setupDeferredMatrixJob(t, "${{ fromJson(needs.generate.outputs.values) }}", map[string]string{"values": `["a","b","c"]`})
	siblings, err := expandDeferredMatrix(t.Context(), job, nil)
	require.NoError(t, err)
	assert.Empty(t, siblings)
	assert.Equal(t, actions_model.StatusFailure, job.Status)
	stop, err := slithub_runner_model.GetStop(t.Context(), job.ID)
	require.NoError(t, err)
	require.NotNil(t, stop)
	assert.Equal(t, registry.KeyActionsMaxJobsPerRun, stop.Rule)
	assert.Zero(t, stop.TaskID)
}
