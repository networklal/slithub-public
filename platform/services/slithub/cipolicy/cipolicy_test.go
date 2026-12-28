// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cipolicy

import (
	"strings"
	"testing"

	actions_model "gitea.dev/models/actions"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor), new(slithub_setting_model.Setting)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	require.NoError(t, slithub_setting_model.Load(t.Context()))
	t.Cleanup(func() { registry.Replace(nil) })
}

// org17 becomes a subgroup of org3 (repositories 23 and 24 belong to org17; 3, 5 and 32 to org3).
func org17UnderOrg3(t *testing.T) {
	grouptree.Replace([]grouptree.Node{{OrgID: 17, ParentID: 3, Segment: "org17", Depth: 2}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
}

func events(t *testing.T, action string) []*audit_model.Event {
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", action).Asc("id").Find(&es))
	return es
}

func repo(t *testing.T, id int64) *repo_model.Repository {
	return unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})
}

func role(t *testing.T, id int64) string {
	s, err := slithub_setting.ScopeOfRepo(t.Context(), repo(t, id))
	require.NoError(t, err)
	return registry.String(registry.KeyActionsPipelineVariablesRole, s)
}

func TestAllowed(t *testing.T) {
	lines := []string{"actions/checkout", "my-org/*@v1", "docker://alpine:*"}
	assert.True(t, Allowed("actions/checkout@v4", lines))
	assert.True(t, Allowed("actions/checkout@main", lines))
	assert.False(t, Allowed("actions/setup-go@v5", lines))
	assert.True(t, Allowed("my-org/build@v1", lines))
	assert.False(t, Allowed("my-org/build@v2", lines))
	assert.True(t, Allowed("docker://alpine:3", lines))
	assert.True(t, Allowed("./.gitea/actions/local", nil))
	assert.False(t, Allowed("actions/checkout@v4", nil))
	assert.True(t, Allowed("actions/checkout@v4", []string{"actions/checkout@*"}))
}

func TestUsesOf(t *testing.T) {
	wf := "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo\n  b:\n    uses: my-org/shared/.gitea/workflows/w.yml@main\n"
	assert.ElementsMatch(t, []string{"actions/checkout@v4", "my-org/shared/.gitea/workflows/w.yml@main"}, usesOf([]byte(wf)))
	assert.Nil(t, usesOf([]byte("jobs: [unclosed")))
}

func value(scope registry.ScopeKind, id int64, key string, v any) registry.Value {
	return registry.Value{ScopeKind: scope, ScopeID: id, Key: key, Value: v}
}

func TestCheckRunDisabled(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	org17UnderOrg3(t)
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	wf := []byte("on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n")
	registry.Replace([]registry.Value{value(registry.ScopeOrg, 3, registry.KeyActionsExecutionPolicy, "disabled")})

	err := CheckRun(ctx, &actions_model.ActionRun{RepoID: 3}, wf)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "rule actions.execution_policy")
	assert.NotNil(t, util.ErrorAsTranslatable(err))
	assert.ErrorIs(t, CheckRun(ctx, &actions_model.ActionRun{RepoID: 23}, wf), util.ErrPermissionDenied) // subgroup follows the parent
	assert.NoError(t, CheckRun(ctx, &actions_model.ActionRun{RepoID: 4}, wf))                            // personal repository: instance row
	assert.Error(t, CheckEnabled(ctx, repo(t, 24)))
}

func TestCheckRunSelected(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	registry.Replace([]registry.Value{
		value(registry.ScopeOrg, 3, registry.KeyActionsExecutionPolicy, "selected"),
		value(registry.ScopeOrg, 3, registry.KeyActionsAllowedActions, "actions/checkout@*\n"),
	})
	wf := func(uses string) []byte {
		return []byte("on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: " + uses + "\n")
	}
	assert.NoError(t, CheckRun(ctx, &actions_model.ActionRun{RepoID: 3}, wf("actions/checkout@v4")))
	assert.NoError(t, CheckRun(ctx, &actions_model.ActionRun{RepoID: 3}, wf("./local")))
	err := CheckRun(ctx, &actions_model.ActionRun{RepoID: 3}, wf("evil-org/x@v1"))
	assert.ErrorIs(t, err, util.ErrInvalidArgument)
	assert.Contains(t, err.Error(), "actions.allowed_actions")
	assert.NoError(t, CheckRun(ctx, &actions_model.ActionRun{RepoID: 4}, wf("evil-org/x@v1"))) // other owner
}

// TestCheckRunSelectedUndecodable (X12-11, BR-ORG-03-008 #2): under selected a workflow whose uses: cannot be decoded
// is refused; under all nothing changes.
func TestCheckRunSelectedUndecodable(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	wf := []byte("on: push\njobs:\n  a:\n    runs-on: x\n    steps: {uses: evil-org/x@v1}\n")
	registry.Replace([]registry.Value{
		value(registry.ScopeOrg, 3, registry.KeyActionsExecutionPolicy, "selected"),
		value(registry.ScopeOrg, 3, registry.KeyActionsAllowedActions, "actions/checkout@*\n"),
	})
	err := CheckRun(ctx, &actions_model.ActionRun{RepoID: 3}, wf)
	assert.ErrorIs(t, err, util.ErrInvalidArgument)
	assert.Contains(t, err.Error(), "actions.allowed_actions")
	registry.Replace([]registry.Value{value(registry.ScopeOrg, 3, registry.KeyActionsExecutionPolicy, "all")})
	assert.NoError(t, CheckRun(ctx, &actions_model.ActionRun{RepoID: 3}, wf))
}

// TestCheckRerunSelected (X12-12, BR-ORG-03-008 #2): a rerun under selected re-checks the jobs of the latest attempt.
func TestCheckRerunSelected(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	r3 := repo(t, 3)
	run := &actions_model.ActionRun{
		Title: "x12", RepoID: 3, OwnerID: r3.OwnerID, WorkflowID: "x12.yaml", Index: 9912, TriggerUserID: 2,
		Ref: "refs/heads/master", CommitSHA: "x12", Event: "push", Status: actions_model.StatusSuccess,
	}
	require.NoError(t, db.Insert(ctx, run))
	payload := func(uses string) []byte {
		return []byte("name: x12\non: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: " + uses + "\n")
	}
	job := &actions_model.ActionRunJob{
		RunID: run.ID, RepoID: 3, OwnerID: r3.OwnerID, CommitSHA: "x12", Name: "a", JobID: "a",
		Status: actions_model.StatusSuccess, WorkflowPayload: payload("evil-org/x@v1"),
	}
	require.NoError(t, db.Insert(ctx, job))
	setPayload := func(b []byte) {
		job.WorkflowPayload = b
		_, err := db.GetEngine(ctx).ID(job.ID).Cols("workflow_payload").Update(job)
		require.NoError(t, err)
	}
	registry.Replace([]registry.Value{
		value(registry.ScopeOrg, 3, registry.KeyActionsExecutionPolicy, "selected"),
		value(registry.ScopeOrg, 3, registry.KeyActionsAllowedActions, "actions/checkout@*\n"),
	})
	err := CheckRerun(ctx, run, r3)
	assert.ErrorIs(t, err, util.ErrInvalidArgument)
	assert.Contains(t, err.Error(), "actions.allowed_actions")
	setPayload([]byte("jobs:\n  a:\n    steps: {uses: evil-org/x@v1}\n"))
	err = CheckRerun(ctx, run, r3)
	assert.ErrorIs(t, err, util.ErrInvalidArgument, "undecodable")
	setPayload(payload("actions/checkout@v4"))
	assert.NoError(t, CheckRerun(ctx, run, r3))
	setPayload(payload("evil-org/x@v1"))
	registry.Replace([]registry.Value{value(registry.ScopeOrg, 3, registry.KeyActionsExecutionPolicy, "all")})
	assert.NoError(t, CheckRerun(ctx, run, r3))
}

func TestSaveOrgPolicy(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	scope := slithub_setting.ScopeOfOrg(org)

	require.NoError(t, SaveOrgPolicy(ctx, owner, org, "disabled", "", "write"))
	assert.Equal(t, "disabled", registry.String(registry.KeyActionsExecutionPolicy, scope))
	es := events(t, "setting_set")
	require.Len(t, es, 1) // only the changed key
	assert.Contains(t, es[0].Metadata, "disabled")

	require.NoError(t, SaveOrgPolicy(ctx, owner, org, "selected", "actions/checkout@*\r\nmy-org/*\r\n", "owner"))
	assert.Len(t, events(t, "setting_set"), 4)
	assert.Equal(t, "actions/checkout@*\nmy-org/*", registry.String(registry.KeyActionsAllowedActions, scope))
	assert.Equal(t, "owner", registry.String(registry.KeyActionsPipelineVariablesRole, scope))

	assert.ErrorIs(t, SaveOrgPolicy(ctx, member, org, "all", "", "write"), util.ErrPermissionDenied)
	err := SaveOrgPolicy(ctx, owner, org, "selected", "bad [pattern", "owner")
	assert.ErrorContains(t, err, "rule allowed_actions")

	require.NoError(t, db.Insert(ctx, &slithub_setting_model.Setting{
		ScopeKind: string(registry.ScopeInstance), SettingKey: registry.KeyActionsExecutionPolicy, Value: `"all"`, Locked: true,
	}))
	require.NoError(t, slithub_setting_model.Load(ctx))
	assert.ErrorIs(t, SaveOrgPolicy(ctx, owner, org, "disabled", "", "owner"), util.ErrAlreadyExist)

	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, owner.ID, true))
	err = SaveOrgPolicy(ctx, owner, org, "all", "", "write")
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), MsgAuditor)
	_, err = MigratePipelineVariables(ctx, owner, org)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Len(t, events(t, "setting_set"), 4)
}

func TestMigratePipelineVariables(t *testing.T) {
	prepare(t)
	org17UnderOrg3(t)
	ctx := t.Context()
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	_, err := actions_model.InsertVariable(ctx, 0, 3, "KEEP", "one", "")
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &actions_model.ActionRun{RepoID: 5, OwnerID: 3, Index: 9001, WorkflowID: "ci.yaml", TriggerEvent: "workflow_dispatch", Status: actions_model.StatusSuccess}))

	n, err := MigratePipelineVariables(ctx, owner, org)
	require.NoError(t, err)
	assert.Equal(t, 3, n) // 32, 23, 24
	assert.Equal(t, "write", role(t, 3))
	assert.Equal(t, "write", role(t, 5))
	for _, id := range []int64{32, 23, 24} {
		assert.Equal(t, "nobody", role(t, id), id)
	}
	assert.Len(t, events(t, "setting_set"), 3)
	sum := events(t, "pipeline_variables_migrate")
	require.Len(t, sum, 1)
	assert.Contains(t, sum[0].Metadata, `"candidates":5`)

	n, err = MigratePipelineVariables(ctx, owner, org)
	require.NoError(t, err)
	assert.Equal(t, 0, n)
	assert.Len(t, events(t, "setting_set"), 3)
}

func TestCopyDefaults(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})

	require.NoError(t, CopyDefaults(ctx, owner, repo(t, 3))) // no organisation row: no copy
	n, err := db.GetEngine(ctx).Count(new(slithub_setting_model.Setting))
	require.NoError(t, err)
	assert.Zero(t, n)

	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	require.NoError(t, SaveOrgPolicy(ctx, owner, org, "all", "", "owner"))
	require.NoError(t, CopyDefaults(ctx, owner, repo(t, 5)))
	s, err := slithub_setting.ScopeOfRepo(ctx, repo(t, 5))
	require.NoError(t, err)
	cur := registry.Resolve(registry.KeyActionsPipelineVariablesRole, s).Current
	require.NotNil(t, cur)
	assert.Equal(t, "owner", cur.Value)

	// a later change of the group default does not touch the copied row
	require.NoError(t, SaveOrgPolicy(ctx, owner, org, "all", "", "write"))
	assert.Equal(t, "owner", role(t, 5))
	assert.Equal(t, "write", role(t, 3))

	require.NoError(t, CopyDefaults(ctx, owner, repo(t, 4))) // personal repository: nothing
	assert.True(t, strings.HasPrefix(role(t, 4), "write"))
}

// TestCheckCalledSelected (X13-31, BR-ORG-03-008 #2): a called workflow is checked against the caller owner's allow
// list under selected; under all it passes.
func TestCheckCalledSelected(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	registry.Replace([]registry.Value{
		value(registry.ScopeOrg, 3, registry.KeyActionsExecutionPolicy, "selected"),
		value(registry.ScopeOrg, 3, registry.KeyActionsAllowedActions, "actions/checkout@*\n"),
	})
	wf := func(uses string) []byte {
		return []byte("on: workflow_call\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: " + uses + "\n")
	}
	err := CheckCalled(ctx, &actions_model.ActionRun{RepoID: 3}, wf("evil-org/x@v1"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `action "evil-org/x@v1" is not allowed by the actions policy of the organisation (rule actions.allowed_actions)`)
	assert.NoError(t, CheckCalled(ctx, &actions_model.ActionRun{RepoID: 3}, wf("actions/checkout@v4")))
	registry.Replace([]registry.Value{value(registry.ScopeOrg, 3, registry.KeyActionsExecutionPolicy, "all")})
	assert.NoError(t, CheckCalled(ctx, &actions_model.ActionRun{RepoID: 3}, wf("evil-org/x@v1")))
	assert.NoError(t, CheckCalled(ctx, &actions_model.ActionRun{RepoID: 3}, wf("actions/checkout@v4")))
}

// TestStopIfDisabled (X13-31, BR-ORG-03-008 #1): a task picked up after workflows were disabled is cancelled.
func TestStopIfDisabled(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	newTask := func() *actions_model.ActionTask {
		run := &actions_model.ActionRun{Title: "x13c", RepoID: 3, OwnerID: 3, WorkflowID: "x13c.yml", Index: 9000 + int64(len(t.Name())), TriggerUserID: 2, Ref: "refs/heads/master", Event: "push", Status: actions_model.StatusRunning}
		require.NoError(t, db.Insert(ctx, run))
		job := &actions_model.ActionRunJob{RunID: run.ID, RepoID: 3, OwnerID: 3, Name: "a", JobID: "a", Status: actions_model.StatusRunning}
		require.NoError(t, db.Insert(ctx, job))
		task := &actions_model.ActionTask{JobID: job.ID, RepoID: 3, OwnerID: 3, Status: actions_model.StatusRunning, TokenHash: "x13c-" + strings.Repeat("0", 8) + job.JobID + run.WorkflowID}
		require.NoError(t, db.Insert(ctx, task))
		return task
	}

	registry.Replace([]registry.Value{value(registry.ScopeOrg, 3, registry.KeyActionsExecutionPolicy, "all")})
	a := newTask()
	stop, err := StopIfDisabled(ctx, a)
	require.NoError(t, err)
	assert.False(t, stop)
	assert.Equal(t, actions_model.StatusRunning, unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: a.ID}).Status)

	registry.Replace([]registry.Value{value(registry.ScopeOrg, 3, registry.KeyActionsExecutionPolicy, "disabled")})
	stop, err = StopIfDisabled(ctx, a)
	require.NoError(t, err)
	assert.True(t, stop)
	assert.Equal(t, actions_model.StatusCancelled, unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: a.ID}).Status)
	assert.Equal(t, actions_model.StatusCancelled, unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRunJob{ID: a.JobID}).Status)
}

// TestStopIfSelectedNarrowed (X15-16, BR-ORG-03-008 A1): the allow list in force at pick-up decides; a job whose
// payload uses an action the narrowed list no longer admits is cancelled.
func TestStopIfSelectedNarrowed(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	run := &actions_model.ActionRun{Title: "x16e", RepoID: 3, OwnerID: 3, WorkflowID: "x16e.yml", Index: 9160, TriggerUserID: 2, Ref: "refs/heads/master", Event: "push", Status: actions_model.StatusRunning}
	require.NoError(t, db.Insert(ctx, run))
	payload := []byte("name: x16e\non: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n")
	job := &actions_model.ActionRunJob{RunID: run.ID, RepoID: 3, OwnerID: 3, Name: "a", JobID: "a", Status: actions_model.StatusRunning, WorkflowPayload: payload}
	require.NoError(t, db.Insert(ctx, job))
	task := &actions_model.ActionTask{JobID: job.ID, RepoID: 3, OwnerID: 3, Status: actions_model.StatusRunning, TokenHash: "x16e-narrowed"}
	require.NoError(t, db.Insert(ctx, task))

	registry.Replace([]registry.Value{
		value(registry.ScopeOrg, 3, registry.KeyActionsExecutionPolicy, "selected"),
		value(registry.ScopeOrg, 3, registry.KeyActionsAllowedActions, "actions/checkout@*\n"),
	})
	stop, err := StopIfDisabled(ctx, task)
	require.NoError(t, err)
	assert.False(t, stop)
	assert.Equal(t, actions_model.StatusRunning, unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: task.ID}).Status)

	registry.Replace([]registry.Value{
		value(registry.ScopeOrg, 3, registry.KeyActionsExecutionPolicy, "selected"),
		value(registry.ScopeOrg, 3, registry.KeyActionsAllowedActions, "actions/setup-go@*\n"),
	})
	stop, err = StopIfDisabled(ctx, task)
	require.NoError(t, err)
	assert.True(t, stop)
	assert.Equal(t, actions_model.StatusCancelled, unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: task.ID}).Status)
	assert.Equal(t, actions_model.StatusCancelled, unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRunJob{ID: job.ID}).Status)
}

// X21a finding 50: an imported repository keeps the group's pipeline variables role.
func TestMigrateRepositoryCopiesDefaults(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &slithub_setting_model.Setting{ScopeKind: string(registry.ScopeOrg), ScopeID: 3, SettingKey: registry.KeyActionsPipelineVariablesRole, Value: `"owner"`}))
	require.NoError(t, slithub_setting_model.Load(ctx))
	(&notifier{}).MigrateRepository(ctx, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}), nil, repo(t, 3))
	has, err := db.GetEngine(ctx).Where("scope_kind = ? AND scope_id = ?", string(registry.ScopeRepo), 3).Exist(new(slithub_setting_model.Setting))
	require.NoError(t, err)
	assert.True(t, has)
}
