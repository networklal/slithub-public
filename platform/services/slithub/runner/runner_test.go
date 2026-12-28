// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	runnerv1 "gitea.dev/actionslib/runner/v1"
	actions_model "gitea.dev/models/actions"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func regOn(scope registry.ScopeKind, id int64, on bool) registry.Value {
	return registry.Value{ScopeKind: scope, ScopeID: id, Key: registry.KeyActionsRunnerRegistrationEnabled, Value: on}
}

func countEvents(t *testing.T, action audit_model.Action) int64 {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

func lastEvent(t *testing.T, action audit_model.Action) map[string]any {
	e := &audit_model.Event{}
	has, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Desc("id").Get(e)
	require.NoError(t, err)
	require.True(t, has, action)
	md := map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(e.Metadata), &md))
	return md
}

// orgRepo is a repository owned by an organisation, personalRepo one owned by a user.
func fixtureRepos(t *testing.T) (orgRepo, personalRepo *repo_model.Repository) {
	orgRepo = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	require.True(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: orgRepo.OwnerID}).IsOrganization())
	personalRepo = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	require.False(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: personalRepo.OwnerID}).IsOrganization())
	return orgRepo, personalRepo
}

func TestIssueTokenGate(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	orgRepo, personalRepo := fixtureRepos(t)

	registry.Replace(nil)
	_, err := IssueToken(ctx, admin, 0, 0)
	assert.ErrorIs(t, err, ErrRegistrationDisabled)

	registry.Replace([]registry.Value{regOn(registry.ScopeOrg, orgRepo.OwnerID, true)})
	before := countEvents(t, ActionRunnerTokenCreate)
	tok, err := IssueToken(ctx, admin, orgRepo.OwnerID, 0)
	require.NoError(t, err)
	assert.NotEmpty(t, tok.Token)
	assert.Equal(t, before+1, countEvents(t, ActionRunnerTokenCreate))
	md := lastEvent(t, ActionRunnerTokenCreate)
	assert.NotContains(t, md["after"], "token")
	again, err := IssueToken(ctx, admin, orgRepo.OwnerID, 0)
	require.NoError(t, err)
	assert.Equal(t, tok.ID, again.ID)
	assert.Equal(t, before+1, countEvents(t, ActionRunnerTokenCreate))

	// a repository of an org whose row is false is refused even with the instance row true
	registry.Replace([]registry.Value{regOn(registry.ScopeInstance, 0, true), regOn(registry.ScopeOrg, orgRepo.OwnerID, false)})
	_, err = IssueToken(ctx, admin, 0, orgRepo.ID)
	assert.ErrorIs(t, err, ErrRegistrationDisabled)
	// a personal repository follows the instance row
	_, err = IssueToken(ctx, admin, 0, personalRepo.ID)
	assert.NoError(t, err)
	registry.Replace(nil)
	_, err = IssueToken(ctx, admin, 0, personalRepo.ID)
	assert.ErrorIs(t, err, ErrRegistrationDisabled)
}

func TestResetToken(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})

	registry.Replace(nil)
	_, err := ResetToken(ctx, admin, 0, 0)
	assert.ErrorIs(t, err, ErrRegistrationDisabled)

	registry.Replace([]registry.Value{regOn(registry.ScopeInstance, 0, true)})
	first, err := IssueToken(ctx, admin, 0, 0)
	require.NoError(t, err)
	before := countEvents(t, ActionRunnerTokenReset)
	second, err := ResetToken(ctx, admin, 0, 0)
	require.NoError(t, err)
	assert.NotEqual(t, first.ID, second.ID)
	assert.Equal(t, before+1, countEvents(t, ActionRunnerTokenReset))
	md := lastEvent(t, ActionRunnerTokenReset)
	assert.NotEqual(t, md["before"].(map[string]any)["token_id"], md["after"].(map[string]any)["token_id"])
}

func TestCheckRegister(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	orgRepo, _ := fixtureRepos(t)
	inst := &actions_model.ActionRunnerToken{}

	registry.Replace([]registry.Value{regOn(registry.ScopeInstance, 0, true)})
	assert.NoError(t, CheckRegister(ctx, inst, true))
	assert.ErrorIs(t, CheckRegister(ctx, inst, false), ErrPersistentRefused)
	registry.Replace([]registry.Value{regOn(registry.ScopeInstance, 0, true), {ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsAllowPersistentRunners, Value: true}})
	assert.NoError(t, CheckRegister(ctx, inst, false))

	registry.Replace([]registry.Value{regOn(registry.ScopeInstance, 0, true), regOn(registry.ScopeOrg, orgRepo.OwnerID, false)})
	assert.ErrorIs(t, CheckRegister(ctx, &actions_model.ActionRunnerToken{RepoID: orgRepo.ID}, true), ErrRegistrationDisabled)
}

func TestRegisterAudited(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	tok, err := actions_model.NewRunnerToken(ctx, 0, 0)
	require.NoError(t, err)
	r := &actions_model.ActionRunner{UUID: "s10-register", Name: "stand-in", Version: "v1", AgentLabels: []string{"ubuntu-latest"}, Ephemeral: true}
	r.GenerateAndFillToken()
	before := countEvents(t, ActionRunnerRegister)
	require.NoError(t, Register(ctx, r, tok))
	assert.NotZero(t, r.ID)
	assert.Equal(t, before+1, countEvents(t, ActionRunnerRegister))
	after := lastEvent(t, ActionRunnerRegister)["after"].(map[string]any)
	assert.Equal(t, "stand-in", after["name"])
	assert.Equal(t, true, after["ephemeral"])
	assert.NotContains(t, after, "token")
}

func TestRunnerUpdateDeleteAudited(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	r := &actions_model.ActionRunner{UUID: "s10-update", Name: "edit-me"}
	r.GenerateAndFillToken()
	require.NoError(t, actions_model.CreateRunner(ctx, r))

	n := countEvents(t, ActionRunnerUpdate)
	require.NoError(t, SetDisabled(ctx, admin, r, true))
	assert.Equal(t, n+1, countEvents(t, ActionRunnerUpdate))
	md := lastEvent(t, ActionRunnerUpdate)
	assert.Equal(t, false, md["before"].(map[string]any)["disabled"])
	assert.Equal(t, true, md["after"].(map[string]any)["disabled"])
	require.NoError(t, SetDisabled(ctx, admin, r, true)) // no change, no event
	assert.Equal(t, n+1, countEvents(t, ActionRunnerUpdate))

	r.Description = "new text"
	require.NoError(t, UpdateDescription(ctx, admin, r))
	assert.Equal(t, n+2, countEvents(t, ActionRunnerUpdate))
	assert.Equal(t, "new text", lastEvent(t, ActionRunnerUpdate)["after"].(map[string]any)["description"])

	d := countEvents(t, ActionRunnerDelete)
	require.NoError(t, Delete(ctx, admin, r))
	assert.Equal(t, d+1, countEvents(t, ActionRunnerDelete))
	unittest.AssertNotExistsBean(t, &actions_model.ActionRunner{ID: r.ID})
}

func TestHoldTasks(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	orgRepo, _ := fixtureRepos(t)
	running, err := db.Count[actions_model.ActionTask](ctx, actions_model.FindTaskOptions{Status: actions_model.StatusRunning})
	require.NoError(t, err)
	require.Positive(t, running)
	inst := &actions_model.ActionRunner{}

	registry.Replace(nil)
	assert.True(t, HoldTasks(ctx, inst), "registration off holds")
	registry.Replace([]registry.Value{regOn(registry.ScopeInstance, 0, true), {ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsMaxRunningTasks, Value: running}})
	assert.True(t, HoldTasks(ctx, inst), "cap reached holds")
	registry.Replace([]registry.Value{regOn(registry.ScopeInstance, 0, true), {ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsMaxRunningTasks, Value: int64(64)}})
	assert.False(t, HoldTasks(ctx, inst))
	registry.Replace([]registry.Value{
		regOn(registry.ScopeInstance, 0, true), regOn(registry.ScopeOrg, orgRepo.OwnerID, false),
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsMaxRunningTasks, Value: int64(64)},
	})
	assert.True(t, HoldTasks(ctx, &actions_model.ActionRunner{RepoID: orgRepo.ID}), "repository runner under an org row false holds")
}

func TestCheckWorkflowSize(t *testing.T) {
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace(nil)
	assert.NoError(t, CheckWorkflowSize(make([]byte, 500*kib)))
	err := CheckWorkflowSize(make([]byte, 501*kib))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "workflow file is 501 KiB, over the maximum of 500 KiB (rule actions.max_workflow_kb)")
}

func TestCheckArtifactSize(t *testing.T) {
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsMaxArtifactMB, Value: int64(1)}})
	assert.NoError(t, CheckArtifactSize(mib))
	err := CheckArtifactSize(2 * mib)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "artifact is 2 MiB, over the maximum of 1 MiB (rule actions.max_artifact_mb)")
}

func TestCheckArtifactLength(t *testing.T) {
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsMaxArtifactMB, Value: int64(1)}})
	assert.ErrorIs(t, CheckArtifactLength(-1), ErrArtifactLength)
	assert.ErrorIs(t, CheckArtifactLength(-1), util.ErrInvalidArgument)
	assert.Contains(t, CheckArtifactLength(-1).Error(), "artifact upload needs a declared length (rule actions.max_artifact_mb)")
	assert.NoError(t, CheckArtifactLength(0))
	assert.NoError(t, CheckArtifactLength(mib))
	assert.Contains(t, CheckArtifactLength(2*mib).Error(), "rule actions.max_artifact_mb")
}

func TestCheckArtifactChunk(t *testing.T) {
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsMaxArtifactMB, Value: int64(1)}})
	assert.NoError(t, CheckArtifactChunk(0, 1023, 1024))
	assert.NoError(t, CheckArtifactChunk(1024, 1024, mib))
	for _, c := range [][3]int64{{-1, 10, 100}, {11, 10, 100}, {0, 100, 100}, {0, 1023, 1}} {
		err := CheckArtifactChunk(c[0], c[1], c[2])
		require.ErrorIs(t, err, util.ErrInvalidArgument, c)
		assert.Contains(t, err.Error(), "artifact chunk range is invalid (rule actions.max_artifact_mb)", c)
	}
	err := CheckArtifactChunk(0, 1023, 2*mib)
	require.ErrorIs(t, err, util.ErrInvalidArgument)
	assert.Contains(t, err.Error(), "artifact is 2 MiB, over the maximum of 1 MiB (rule actions.max_artifact_mb)")
}

func TestHoldTasksParallelPickTaskNeverExceedsMax(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	running, err := db.Count[actions_model.ActionTask](ctx, actions_model.FindTaskOptions{Status: actions_model.StatusRunning})
	require.NoError(t, err)
	registry.Replace([]registry.Value{regOn(registry.ScopeInstance, 0, true), {ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsMaxRunningTasks, Value: running + 1}})

	var wg sync.WaitGroup
	var mu sync.Mutex
	inserts := 0
	for i := range 2 {
		wg.Go(func() {
			release, hold := HoldPick(ctx, &actions_model.ActionRunner{})
			if hold {
				return
			}
			defer release()
			task := &actions_model.ActionTask{JobID: 990000 + int64(i), RepoID: 4, OwnerID: 5, Status: actions_model.StatusRunning, TokenHash: fmt.Sprintf("x8-19-%d", i)}
			if assert.NoError(t, db.Insert(ctx, task)) {
				mu.Lock()
				inserts++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	assert.Equal(t, 1, inserts)
	n, err := db.Count[actions_model.ActionTask](ctx, actions_model.FindTaskOptions{Status: actions_model.StatusRunning})
	require.NoError(t, err)
	assert.Equal(t, running+1, n)
}

func TestLogClasses(t *testing.T) {
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace(nil)
	classes := LogClasses(t.Context())
	require.Len(t, classes, 6)
	names := make([]string, 0, len(classes))
	for _, c := range classes {
		names = append(names, c.Name)
		assert.True(t, strings.HasPrefix(c.Retention, "slithub.logs."), c.Name)
		assert.NotEmpty(t, c.Storage, c.Name)
	}
	assert.Equal(t, []string{"slithub.logs.application", "slithub.logs.access", "slithub.logs.router", "slithub.logs.audit", "slithub.logs.job", "slithub.logs.artifacts"}, names)
	assert.Equal(t, "slithub.logs.kept_with_run", classes[4].Retention)

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsLogRetentionDays, Value: int64(30)}})
	job := LogClasses(t.Context())[4]
	assert.Equal(t, "slithub.logs.kept_days", job.Retention)
	assert.Equal(t, int64(30), job.Days)
}

// TestFilterLogUpdate: a task above the log bound stores nothing and acks the dropped rows (X10-28).
func TestFilterLogUpdate(t *testing.T) {
	task := &actions_model.ActionTask{ID: 1, LogSize: 1 << 62}
	rows, ack, cut, err := FilterLogUpdate(t.Context(), task, []*runnerv1.LogRow{{Content: "x"}}, 5, 5, 3)
	require.NoError(t, err)
	assert.True(t, cut)
	assert.Empty(t, rows)
	assert.EqualValues(t, 8, ack)
}

func TestFinalAck(t *testing.T) {
	assert.EqualValues(t, 4, FinalAck(4, 9, false))
	assert.EqualValues(t, 9, FinalAck(4, 9, true))
	assert.EqualValues(t, 12, FinalAck(12, 9, true))
}
