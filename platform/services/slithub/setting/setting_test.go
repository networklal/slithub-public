// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const viewKey = registry.KeyAuditViewWindowDays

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

func user(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func repoScope(t *testing.T, id int64) registry.Scope {
	r := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})
	s, err := ScopeOfRepo(t.Context(), r)
	require.NoError(t, err)
	return s
}

func events(t *testing.T, action audit_model.Action) []*audit_model.Event {
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(action)).Asc("id").Find(&es))
	return es
}

func rows(t *testing.T) int64 {
	n, err := db.GetEngine(t.Context()).Count(new(slithub_setting_model.Setting))
	require.NoError(t, err)
	return n
}

func TestSetAudited(t *testing.T) {
	prepare(t)
	admin := user(t, 1)
	res, err := Set(t.Context(), admin, ScopeInstance(), registry.KeyRepoMaxCreation, float64(3))
	require.NoError(t, err)
	assert.Equal(t, int64(3), res.Value)
	assert.Equal(t, "instance", res.Source)
	assert.Equal(t, int64(3), registry.Int(registry.KeyRepoMaxCreation, ScopeInstance()))

	es := events(t, ActionSet)
	require.Len(t, es, 1)
	var md map[string]any
	require.NoError(t, json.Unmarshal([]byte(es[0].Metadata), &md))
	assert.Nil(t, md["before"])
	after := md["after"].(map[string]any)
	assert.Equal(t, registry.KeyRepoMaxCreation, after["key"])
	assert.InDelta(t, 3, after["value"], 0)
	assert.Equal(t, "instance", after["scope"])

	// same value: nothing recorded
	_, err = Set(t.Context(), admin, ScopeInstance(), registry.KeyRepoMaxCreation, float64(3))
	require.NoError(t, err)
	assert.Len(t, events(t, ActionSet), 1)

	_, err = Set(t.Context(), admin, ScopeInstance(), registry.KeyRepoMaxCreation, float64(-1))
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	_, err = Set(t.Context(), admin, ScopeInstance(), "no.such", float64(1))
	assert.ErrorIs(t, err, util.ErrNotExist)
}

func TestPermissions(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	owner := user(t, 2) // owner of org3
	org := user(t, 3)

	_, err := Set(ctx, owner, ScopeInstance(), registry.KeyRepoMaxCreation, float64(1))
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	_, err = Set(ctx, owner, ScopeOfOrg(org), viewKey, float64(5))
	require.NoError(t, err)
	_, err = Set(ctx, owner, repoScope(t, 3), viewKey, float64(6)) // private repo of org3
	require.NoError(t, err)
	assert.Equal(t, int64(6), registry.Int(viewKey, repoScope(t, 3)))
	assert.Equal(t, int64(5), registry.Int(viewKey, repoScope(t, 5)))

	_, err = Set(ctx, owner, repoScope(t, 2), viewKey, float64(7)) // own personal repository
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	_, err = Set(ctx, user(t, 5), repoScope(t, 3), viewKey, float64(7)) // cannot see it
	assert.ErrorIs(t, err, util.ErrNotExist)
	_, err = List(ctx, user(t, 5), registry.Scope{}, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}))
	assert.ErrorIs(t, err, util.ErrNotExist)
}

func TestLock(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin, owner := user(t, 1), user(t, 2)

	res, err := Lock(ctx, admin, ScopeInstance(), viewKey)
	require.NoError(t, err)
	assert.True(t, res.Locked)
	assert.Equal(t, int64(90), res.Value)
	_, err = Set(ctx, owner, repoScope(t, 3), viewKey, float64(7))
	assert.ErrorIs(t, err, util.ErrAlreadyExist)
	assert.ErrorContains(t, err, "rule locked")
	_, err = Set(ctx, admin, ScopeOfOrg(user(t, 3)), viewKey, float64(7))
	assert.ErrorIs(t, err, util.ErrAlreadyExist)

	_, err = Unlock(ctx, admin, ScopeInstance(), viewKey)
	require.NoError(t, err)
	_, err = Set(ctx, owner, repoScope(t, 3), viewKey, float64(7))
	require.NoError(t, err)

	_, err = Lock(ctx, admin, ScopeInstance(), registry.KeyAuditVerifyPageSize)
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.Len(t, events(t, ActionLock), 1)
	assert.Len(t, events(t, ActionUnlock), 1)
}

func TestOrgLockOwnerRefused(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin, owner, org := user(t, 1), user(t, 2), user(t, 3)

	_, err := Lock(ctx, admin, ScopeOfOrg(org), viewKey)
	require.NoError(t, err)
	err = Unset(ctx, owner, ScopeOfOrg(org), viewKey)
	assert.ErrorIs(t, err, util.ErrAlreadyExist)
	assert.ErrorContains(t, err, "rule locked")
	_, err = Set(ctx, owner, ScopeOfOrg(org), viewKey, float64(7))
	assert.ErrorIs(t, err, util.ErrAlreadyExist)

	row, has, err := slithub_setting_model.Get(ctx, registry.ScopeOrg, org.ID, viewKey)
	require.NoError(t, err)
	require.True(t, has)
	assert.True(t, row.Locked)
	assert.Equal(t, "90", row.Value)
	assert.Empty(t, events(t, ActionUnset))
	assert.Empty(t, events(t, ActionSet))
}

func TestRecordFailureRollsBack(t *testing.T) {
	prepare(t)
	// a chain row the head does not know makes the next chained insert fail (F2)
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainRow{Seq: 1, EventID: 999999, StableID: "x", SchemaVersion: 1}))
	_, err := Set(t.Context(), user(t, 1), ScopeInstance(), registry.KeyRepoMaxCreation, float64(2))
	require.Error(t, err)
	assert.Zero(t, rows(t))
}

func TestExportApply(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := user(t, 1)
	_, err := Set(ctx, admin, ScopeInstance(), registry.KeyRepoMaxCreation, float64(4))
	require.NoError(t, err)
	_, err = Set(ctx, admin, repoScope(t, 2), viewKey, float64(8)) // personal repository: no lock above
	require.NoError(t, err)
	_, err = Lock(ctx, admin, ScopeOfOrg(user(t, 3)), viewKey)
	require.NoError(t, err)

	doc, err := Export(ctx, admin)
	require.NoError(t, err)
	require.Len(t, doc.Settings, 3)
	assert.Equal(t, []string{"instance", "org", "repo"}, []string{doc.Settings[0].Scope, doc.Settings[1].Scope, doc.Settings[2].Scope})

	// round trip through JSON, as over REST
	b, err := json.Marshal(doc)
	require.NoError(t, err)
	var back structs.SlithubSettingsDocument
	require.NoError(t, json.Unmarshal(b, &back))
	res, err := Apply(ctx, admin, &back, false)
	require.NoError(t, err)
	assert.Empty(t, res.Changes)

	n := len(events(t, ActionSet))
	back.Settings = back.Settings[:1]
	res, err = Apply(ctx, admin, &back, true)
	require.NoError(t, err)
	assert.Len(t, res.Changes, 2)
	assert.Equal(t, int64(3), rows(t))
	assert.Len(t, events(t, ActionSet), n)

	res, err = Apply(ctx, admin, &back, false)
	require.NoError(t, err)
	assert.Len(t, res.Changes, 2)
	assert.Equal(t, int64(1), rows(t))
	assert.Len(t, events(t, ActionUnset), 2)

	bad := &structs.SlithubSettingsDocument{Version: 1, Settings: []structs.SlithubSettingsDocumentItem{
		{Scope: "instance", Key: "no.such", Value: float64(1)},
		{Scope: "instance", Key: registry.KeyAuditVerifyPageSize, Value: float64(20000)},
		{Scope: "instance", Key: registry.KeyRepoMaxCreation, Value: float64(1)},
		{Scope: "instance", Key: registry.KeyRepoMaxCreation, Value: float64(2)},
	}}
	_, err = Apply(ctx, admin, bad, false)
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	for _, rule := range []string{"unknown_key", "rule max", "duplicate"} {
		assert.ErrorContains(t, err, rule)
	}
	assert.Equal(t, int64(1), rows(t))

	_, err = Apply(ctx, user(t, 2), bad, true)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
}

func TestSetManyAsRefusesNonAdminInstance(t *testing.T) {
	prepare(t)
	err := SetManyAs(t.Context(), user(t, 2), ScopeInstance(), map[string]any{viewKey: float64(5)}, nil)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.EqualValues(t, 0, rows(t))
	assert.Empty(t, events(t, ActionSet))
}

func TestSetManyAsRefusesOrgOwnerAdminOnly(t *testing.T) {
	prepare(t)
	err := SetManyAs(t.Context(), user(t, 2), ScopeOfOrg(user(t, 3)), map[string]any{registry.KeyRepoMaxCreation: float64(1)}, nil)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.ErrorContains(t, err, "admin_only")
	assert.EqualValues(t, 0, rows(t))
}

func TestSetManyAsRefusesLockedAbove(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	_, err := Lock(ctx, user(t, 1), ScopeInstance(), viewKey)
	require.NoError(t, err)
	err = SetManyAs(ctx, user(t, 2), ScopeOfOrg(user(t, 3)), map[string]any{viewKey: float64(7)}, nil)
	assert.ErrorIs(t, err, util.ErrAlreadyExist)
	assert.ErrorContains(t, err, "rule locked")
	_, has, err := slithub_setting_model.Get(ctx, registry.ScopeOrg, 3, viewKey)
	require.NoError(t, err)
	assert.False(t, has)
}

func TestSetManyAsSetAndUnsetAtomic(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := user(t, 1)
	before := registry.Int(registry.KeyRepoMaxCreation, ScopeInstance())
	err := SetManyAs(ctx, admin, ScopeInstance(), map[string]any{registry.KeyRepoMaxCreation: float64(3)}, []string{"no.such"})
	assert.ErrorIs(t, err, util.ErrNotExist)
	assert.EqualValues(t, 0, rows(t))
	assert.Equal(t, before, registry.Int(registry.KeyRepoMaxCreation, ScopeInstance()))

	require.NoError(t, SetManyAs(ctx, admin, ScopeInstance(), map[string]any{registry.KeyRepoMaxCreation: float64(3), viewKey: float64(5)}, nil))
	require.NoError(t, SetManyAs(ctx, admin, ScopeInstance(), map[string]any{registry.KeyRepoMaxCreation: float64(4)}, []string{viewKey}))
	assert.Equal(t, int64(4), registry.Int(registry.KeyRepoMaxCreation, ScopeInstance()))
	assert.Equal(t, int64(90), registry.Int(viewKey, ScopeInstance()))
	assert.Len(t, events(t, ActionUnset), 1)
	assert.Len(t, events(t, ActionSet), 3)
}

// TestOwnerLock: an organisation owner locks, changes and removes repos.builtin_templates on the own organisation; // slithub: BR-REPO-01-009
// every other key keeps the lock for site administrators.
func TestOwnerLock(t *testing.T) { // slithub: BR-REPO-01-009
	prepare(t)
	ctx := t.Context()
	owner, org := user(t, 2), user(t, 3)
	s, key := ScopeOfOrg(org), registry.KeyReposBuiltinTemplates

	res, err := Lock(ctx, owner, s, key)
	require.NoError(t, err)
	assert.True(t, res.Locked)
	_, err = Set(ctx, owner, s, key, false)
	require.NoError(t, err)
	_, err = Set(ctx, user(t, 5), s, key, true)
	require.Error(t, err)
	require.NoError(t, Unset(ctx, owner, s, key))

	_, err = Lock(ctx, owner, s, viewKey)
	require.Error(t, err, "other keys stay with site administrators")
}
