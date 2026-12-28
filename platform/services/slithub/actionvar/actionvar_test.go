// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actionvar

import (
	"testing"

	actions_model "gitea.dev/models/actions"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	policy_model "gitea.dev/models/slithub/policy"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func protectAt(values ...registry.Value) { registry.Replace(values) }

func TestProtectNewVariable(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	on := registry.Value{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsProtectNewVariables, Value: true}

	protectAt()
	v, err := actions_model.InsertVariable(ctx, 0, 4, "OFF_VAR", "x", "")
	require.NoError(t, err)
	require.NoError(t, ProtectNewVariable(ctx, v))
	assert.False(t, VariableProtected(ctx, v.ID))

	protectAt(on)
	v, err = actions_model.InsertVariable(ctx, 0, 4, "ON_VAR", "x", "")
	require.NoError(t, err)
	require.NoError(t, ProtectNewVariable(ctx, v))
	assert.True(t, VariableProtected(ctx, v.ID))

	// an org row overrides the instance default for that org's variables (org 3)
	protectAt(on, registry.Value{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyActionsProtectNewVariables, Value: false})
	v, err = actions_model.InsertVariable(ctx, 3, 0, "ORG_VAR", "x", "")
	require.NoError(t, err)
	require.NoError(t, ProtectNewVariable(ctx, v))
	assert.False(t, VariableProtected(ctx, v.ID))
}

func TestVariablesOfRunHidesProtected(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	run := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRun{ID: 791})
	v, err := actions_model.InsertVariable(ctx, 0, run.RepoID, "SECRETISH", "s", "")
	require.NoError(t, err)
	_, err = actions_model.InsertVariable(ctx, 0, run.RepoID, "PLAIN", "p", "")
	require.NoError(t, err)
	require.NoError(t, policy_model.ProtectVariable(ctx, v.ID))

	run.Ref = "refs/heads/feature"
	vars, err := VariablesOfRun(ctx, run)
	require.NoError(t, err)
	assert.NotContains(t, vars, "SECRETISH")
	assert.Equal(t, "p", vars["PLAIN"])

	// x3: an unprotected global variable of the same name does not show through the hidden repository one
	_, err = actions_model.InsertVariable(ctx, 0, 0, "SECRETISH", "global", "")
	require.NoError(t, err)
	vars, err = VariablesOfRun(ctx, run)
	require.NoError(t, err)
	assert.NotContains(t, vars, "SECRETISH")

	require.NoError(t, db.Insert(ctx, &git_model.ProtectedBranch{RepoID: run.RepoID, RuleName: "main"}))
	run.Ref = "refs/heads/main"
	vars, err = VariablesOfRun(ctx, run)
	require.NoError(t, err)
	assert.Equal(t, "s", vars["SECRETISH"])
}

func TestProtectNewVariableAudited(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	protectAt(registry.Value{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsProtectNewVariables, Value: true})
	v, err := actions_model.InsertVariable(ctx, 0, 4, "AUDITED_VAR", "x", "")
	require.NoError(t, err)
	require.NoError(t, ProtectNewVariable(ctx, v))
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Where("action = ?", string(ActionVariableProtect)).Find(&es))
	require.Len(t, es, 1)
	assert.Equal(t, user_model.GhostUserID, es[0].ActorID, "no signed-in user: Ghost")
	md := audit_model.DecodeMetadata(es[0].Metadata)
	after := md["after"].(map[string]any)
	assert.Equal(t, "AUDITED_VAR", after["name"])
	assert.Equal(t, registry.KeyActionsProtectNewVariables, after["rule"])
	assert.Nil(t, md["before"])
}

func TestVariablesOfRunGroupAncestors(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	// org3 is the root, org17 its subgroup, org19 a subgroup of org17; repository 27 belongs to org19
	grouptree.Replace([]grouptree.Node{{OrgID: 17, ParentID: 3, Segment: "org17", Depth: 2}, {OrgID: 19, ParentID: 17, Segment: "org19", Depth: 3}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	ctx := t.Context()
	run := &actions_model.ActionRun{RepoID: 27, Ref: "refs/heads/feature"}
	add := func(ownerID, repoID int64, name, value string) *actions_model.ActionVariable {
		v, err := actions_model.InsertVariable(ctx, ownerID, repoID, name, value, "")
		require.NoError(t, err)
		return v
	}
	add(0, 0, "ALL", "instance")
	add(0, 0, "FAR", "instance")
	add(3, 0, "ROOT_ONLY", "root")
	add(3, 0, "FAR", "root")
	add(3, 0, "NEAR", "root")
	add(17, 0, "NEAR", "parent")
	add(17, 0, "OWN", "parent")
	add(19, 0, "OWN", "owner")
	add(19, 0, "REPO", "owner")
	add(0, 27, "REPO", "repo")
	hidden := add(17, 0, "HIDDEN", "parent")
	add(3, 0, "HIDDEN", "root")
	require.NoError(t, policy_model.ProtectVariable(ctx, hidden.ID))

	vars, err := VariablesOfRun(ctx, run)
	require.NoError(t, err)
	assert.Equal(t, "instance", vars["ALL"])
	assert.Equal(t, "root", vars["ROOT_ONLY"])
	assert.Equal(t, "root", vars["FAR"])
	assert.Equal(t, "parent", vars["NEAR"])
	assert.Equal(t, "owner", vars["OWN"])
	assert.Equal(t, "repo", vars["REPO"])
	assert.NotContains(t, vars, "HIDDEN") // protected parent variable on an unprotected ref hides the root one too

	// a repository of another organisation gets none of them
	other, err := VariablesOfRun(ctx, &actions_model.ActionRun{RepoID: 4, Ref: "refs/heads/feature"})
	require.NoError(t, err)
	assert.NotContains(t, other, "ROOT_ONLY")
}
