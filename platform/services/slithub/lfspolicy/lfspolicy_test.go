// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package lfspolicy

import (
	"context"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	registry.Replace(nil)
	t.Cleanup(func() { registry.Replace(nil) })
}

func repo(t *testing.T, id int64) *repo_model.Repository {
	return unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})
}

func user(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func row(kind registry.ScopeKind, id int64, value, locked bool) registry.Value {
	return registry.Value{ScopeKind: kind, ScopeID: id, Key: registry.KeyLFSEnabled, Value: value, Locked: locked}
}

// repository 1 belongs to user2, repository 3 to organisation 3
func TestRefusal(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	assert.Empty(t, Refusal(ctx, repo(t, 1)))
	assert.Empty(t, Refusal(ctx, repo(t, 3)))

	registry.Replace([]registry.Value{row(registry.ScopeOrg, 3, false, false)})
	assert.Contains(t, Refusal(ctx, repo(t, 3)), "set at organisation scope")
	registry.Replace([]registry.Value{row(registry.ScopeOrg, 3, false, false), row(registry.ScopeRepo, 3, true, false)})
	assert.Empty(t, Refusal(ctx, repo(t, 3)), "an unlocked organisation value is overridden")
	registry.Replace([]registry.Value{row(registry.ScopeOrg, 3, false, true), row(registry.ScopeRepo, 3, true, false)})
	assert.Contains(t, Refusal(ctx, repo(t, 3)), "set at organisation scope")
	registry.Replace([]registry.Value{row(registry.ScopeRepo, 1, false, false)})
	assert.Contains(t, Refusal(ctx, repo(t, 1)), "set at repository scope")

	// organisation 3 as a subgroup of group 99: a lock of the parent group holds against the repository's own value
	grouptree.Replace([]grouptree.Node{{OrgID: 3, ParentID: 99, Segment: "sub", Depth: 1}}, map[int64]string{99: "rootg"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	registry.Replace([]registry.Value{row(registry.ScopeOrg, 99, false, true), row(registry.ScopeRepo, 3, true, false)})
	assert.Contains(t, Refusal(ctx, repo(t, 3)), "set at organisation scope")

	registry.Replace([]registry.Value{row(registry.ScopeRepo, 1, true, false)})
	require.NoError(t, SetUser(ctx, user(t, 1), user(t, 2), false))
	assert.Contains(t, Refusal(ctx, repo(t, 1)), "set at user scope")
	assert.Empty(t, Refusal(ctx, repo(t, 3)), "the user switch does not cover organisation repositories")
}

func TestAccepts(t *testing.T) {
	prepare(t)
	for _, on := range []bool{true, false} {
		reset := test.MockVariableValue(&setting.LFS.StartServer, on)
		assert.Equal(t, on, Accepts(t.Context(), repo(t, 1)))
		reset()
	}
}

func TestDecide(t *testing.T) {
	org := registry.Scope{Kind: registry.ScopeOrg, ID: 3, OrgID: 3}
	rp := registry.Scope{Kind: registry.ScopeRepo, ID: 3, OrgID: 3}
	eff := func(v registry.Value) registry.Effective {
		return registry.Effective{Value: v.Value, Row: &v, LockedAt: map[bool]registry.ScopeKind{true: v.ScopeKind}[v.Locked]}
	}
	for name, c := range map[string]struct {
		want    bool
		eff     registry.Effective
		written registry.Scope
		write   bool
		locked  bool
	}{
		"default, unchanged":         {true, registry.Effective{Value: true}, rp, false, false},
		"default, changed":           {false, registry.Effective{Value: true}, rp, true, false},
		"locked above, other value":  {true, eff(row(registry.ScopeOrg, 3, false, true)), rp, false, true},
		"locked above, same value":   {false, eff(row(registry.ScopeOrg, 3, false, true)), rp, false, false},
		"locked by a parent group":   {true, eff(row(registry.ScopeOrg, 7, false, true)), org, false, true},
		"own lock of the same scope": {true, eff(row(registry.ScopeOrg, 3, false, true)), org, true, false},
	} {
		write, err := Decide(c.want, c.eff, c.written)
		assert.Equal(t, c.write, write, name)
		if c.locked {
			assert.ErrorIs(t, err, util.ErrAlreadyExist, name)
		} else {
			assert.NoError(t, err, name)
		}
	}
}

func TestSetUser(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	assert.ErrorIs(t, SetUser(ctx, user(t, 2), user(t, 4), false), util.ErrPermissionDenied)
	assert.ErrorIs(t, SetUser(ctx, user(t, 1), user(t, 3), false), util.ErrUnprocessableContent)
	for _, enabled := range []bool{true, false, false, true} {
		require.NoError(t, SetUser(ctx, user(t, 1), user(t, 2), enabled))
	}
	var events []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Where("action = ?", string(ActionUserSet)).Asc("id").Find(&events))
	require.Len(t, events, 2)
	assert.Contains(t, events[0].Metadata, `"before":{"enabled":true}`)
	assert.Contains(t, events[0].Metadata, `"after":{"enabled":false}`)
	assert.Contains(t, events[1].Metadata, `"after":{"enabled":true}`)
}

// TestAcceptsInsideTx (H5): the fork hook runs inside a transaction; every read uses its context.
func TestAcceptsInsideTx(t *testing.T) {
	prepare(t)
	defer test.MockVariableValue(&setting.LFS.StartServer, true)()
	r := repo(t, 3)
	require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error {
		assert.True(t, Accepts(ctx, r))
		return nil
	}))
}
