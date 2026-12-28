// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner

import (
	"strings"
	"testing"

	"gitea.dev/actionslib/pkg/model"
	runnerv1 "gitea.dev/actionslib/runner/v1"
	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	secret_model "gitea.dev/models/secret"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/actions/jobparser"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFilterLogRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	task := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: 47})
	_, err := secret_model.InsertEncryptedSecret(ctx, 0, task.RepoID, "S10_SECRET", "hunter2-value", "")
	require.NoError(t, err)
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsSecretsUnprotectedRefs, Value: true},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsMaxLogSizeMB, Value: int64(1)},
	})

	task.LogSize = 0
	rows, cut, err := FilterLogRows(ctx, task, []*runnerv1.LogRow{{Content: "token hunter2-value here"}, {Content: "plain"}})
	require.NoError(t, err)
	assert.False(t, cut)
	require.Len(t, rows, 2)
	assert.Equal(t, "token *** here", rows[0].Content)
	assert.Equal(t, "plain", rows[1].Content)

	// A-80: the row that passes the threshold is stored, then one marker row; later rows are absent
	task.LogSize = mib - cutHeadroom - 3
	rows, cut, err = FilterLogRows(ctx, task, []*runnerv1.LogRow{{Content: "ab"}, {Content: "cdef"}, {Content: "gh"}})
	require.NoError(t, err)
	assert.True(t, cut)
	require.Len(t, rows, 2)
	assert.Equal(t, "ab", rows[0].Content)
	assert.Equal(t, "log cut at 1 MiB (rule actions.max_log_size_mb)", rows[1].Content)

	// a task above the threshold stores nothing
	task.LogSize = mib - cutHeadroom + 1
	rows, cut, err = FilterLogRows(ctx, task, []*runnerv1.LogRow{{Content: "ab"}})
	require.NoError(t, err)
	assert.True(t, cut)
	assert.Empty(t, rows)
	assert.EqualValues(t, 20, CutAck(17, 17, 3))
	assert.EqualValues(t, 17, CutAck(17, 10, 3))
}

func TestFilterLogRowsRefusesWithoutMask(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace(nil)
	rows, _, err := FilterLogRows(t.Context(), &actions_model.ActionTask{ID: 999999, JobID: 999999}, []*runnerv1.LogRow{{Content: "secret?"}})
	require.Error(t, err)
	assert.Empty(t, rows)
}

func dispatchOf(t *testing.T, yaml string) *model.WorkflowDispatch {
	t.Helper()
	w, err := jobparser.ReadWorkflow([]byte(yaml))
	require.NoError(t, err)
	return w.WorkflowDispatchConfig()
}

func TestCheckDispatchInputs(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	withInputs := dispatchOf(t, "on:\n  workflow_dispatch:\n    inputs:\n      name:\n        type: string\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n")
	noInputs := dispatchOf(t, "on:\n  workflow_dispatch:\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n")
	repo4 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4})
	writer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4}) // write collaborator of repo 4
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: repo4.OwnerID})
	role := func(scope registry.ScopeKind, id int64, v string) registry.Value {
		return registry.Value{ScopeKind: scope, ScopeID: id, Key: registry.KeyActionsPipelineVariablesRole, Value: v}
	}
	refused := func(err error) bool {
		return err != nil && strings.Contains(err.Error(), "rule actions.pipeline_variables_role") && util.ErrorAsTranslatable(err) != nil
	}

	registry.Replace(nil)
	assert.NoError(t, CheckDispatchInputs(ctx, writer, repo4, withInputs))

	registry.Replace([]registry.Value{role(registry.ScopeInstance, 0, "admin")})
	assert.True(t, refused(CheckDispatchInputs(ctx, writer, repo4, withInputs)))
	assert.NoError(t, CheckDispatchInputs(ctx, owner, repo4, withInputs))
	// BR-ORG-03-027 #4: only a supplied value (not the default) is refused.
	assert.NoError(t, CheckDispatchSupplied(ctx, writer, repo4, withInputs, map[string]any{"name": ""}))
	assert.True(t, refused(CheckDispatchSupplied(ctx, writer, repo4, withInputs, map[string]any{"name": "x"})))

	registry.Replace([]registry.Value{role(registry.ScopeInstance, 0, "nobody")})
	assert.True(t, refused(CheckDispatchInputs(ctx, owner, repo4, withInputs)))
	assert.NoError(t, CheckDispatchInputs(ctx, owner, repo4, noInputs))
	assert.NoError(t, CheckDispatchInputs(ctx, owner, repo4, nil))

	// the org row overrides the instance row for repositories of that org
	repo3 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	registry.Replace([]registry.Value{role(registry.ScopeInstance, 0, "nobody"), role(registry.ScopeOrg, repo3.OwnerID, "write")})
	assert.NoError(t, CheckDispatchInputs(ctx, user2, repo3, withInputs))
	registry.Replace([]registry.Value{role(registry.ScopeOrg, repo3.OwnerID, "nobody")})
	assert.True(t, refused(CheckDispatchInputs(ctx, user2, repo3, withInputs)))
}

func TestCheckDispatchInputsOwner(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	withInputs := dispatchOf(t, "on:\n  workflow_dispatch:\n    inputs:\n      name:\n        type: string\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n")
	repo4 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4})
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: repo4.OwnerID})
	_, err := db.GetEngine(ctx).Where("repo_id = ? AND user_id = ?", repo4.ID, admin.ID).Cols("mode").Update(&repo_model.Collaboration{Mode: perm.AccessModeAdmin})
	require.NoError(t, err)
	require.NoError(t, repo4.LoadOwner(ctx))
	require.NoError(t, access_model.RecalculateAccesses(ctx, repo4))
	role := func(scope registry.ScopeKind, id int64, v string) registry.Value {
		return registry.Value{ScopeKind: scope, ScopeID: id, Key: registry.KeyActionsPipelineVariablesRole, Value: v}
	}

	registry.Replace([]registry.Value{role(registry.ScopeInstance, 0, "admin")})
	assert.NoError(t, CheckDispatchInputs(ctx, admin, repo4, withInputs))
	registry.Replace([]registry.Value{role(registry.ScopeInstance, 0, "owner")})
	assert.Error(t, CheckDispatchInputs(ctx, admin, repo4, withInputs))
	assert.NoError(t, CheckDispatchInputs(ctx, owner, repo4, withInputs))

	// the repository row wins over the organisation row
	repo3 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	registry.Replace([]registry.Value{role(registry.ScopeOrg, repo3.OwnerID, "nobody"), role(registry.ScopeRepo, repo3.ID, "owner")})
	assert.NoError(t, CheckDispatchInputs(ctx, user2, repo3, withInputs))
	registry.Replace([]registry.Value{role(registry.ScopeOrg, repo3.OwnerID, "write"), role(registry.ScopeRepo, repo3.ID, "nobody")})
	assert.Error(t, CheckDispatchInputs(ctx, user2, repo3, withInputs))
}

// TestCheckDispatchSuppliedBoolean (D-155, BR-ADMIN-03-024 R1): a boolean input given as its default, also when the
// default is empty (false) or the value is sent as a boolean, is not supplied; a changed boolean is.
func TestCheckDispatchSuppliedBoolean(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	wd := dispatchOf(t, "on:\n  workflow_dispatch:\n    inputs:\n      off:\n        type: boolean\n      on:\n        type: boolean\n        default: true\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n")
	repo4 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: repo4.OwnerID})
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsPipelineVariablesRole, Value: registry.PipelineVariablesNobody}})
	refused := func(err error) bool {
		return err != nil && strings.Contains(err.Error(), "rule actions.pipeline_variables_role")
	}

	assert.NoError(t, CheckDispatchSupplied(ctx, owner, repo4, wd, map[string]any{"off": "false", "on": true}))
	assert.True(t, refused(CheckDispatchSupplied(ctx, owner, repo4, wd, map[string]any{"off": "true"})))
}
