// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actionvar

import (
	"context"
	"testing"
	"time"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/perm"
	deploytoken_model "gitea.dev/models/slithub/deploytoken"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeployUserVariable(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.SecretKey, "s43-test-key")()
	// org3 is the root, org17 its subgroup, org19 a subgroup of org17; repository 27 belongs to org19
	grouptree.Replace([]grouptree.Node{{OrgID: 17, ParentID: 3, Segment: "org17", Depth: 2}, {OrgID: 19, ParentID: 17, Segment: "org19", Depth: 3}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	ctx := t.Context()
	user := func(repoID int64) (string, bool) {
		vars, err := VariablesOfRun(ctx, &actions_model.ActionRun{RepoID: repoID, Ref: "refs/heads/feature"})
		require.NoError(t, err)
		v, ok := vars["CI_DEPLOY_USER"]
		return v, ok
	}
	project := func(repoID int64, username string, expires int64) {
		key, err := deploykey_model.AddDeployKeyToken(ctx, repoID, deploytoken_model.ReservedName, perm.AccessModeRead)
		require.NoError(t, err)
		side := &deploytoken_model.Side{KeyID: key.ID, Username: username, ExpiresUnix: expires}
		require.NoError(t, side.Seal(key.Name, key.Token))
		require.NoError(t, deploytoken_model.Insert(ctx, side))
	}

	_, ok := user(27)
	assert.False(t, ok, "no token")
	_, err := deploytoken_model.NewGroupToken(ctx, 3, deploytoken_model.ReservedName, perm.AccessModeRead, &deploytoken_model.Side{Username: "grp"})
	require.NoError(t, err)
	v, _ := user(27)
	assert.Equal(t, "grp", v, "a group token reaches a child project")
	_, ok = user(1)
	assert.False(t, ok, "none for a project outside the group")

	project(27, "proj", 0)
	v, _ = user(27)
	assert.Equal(t, "proj", v, "the project token wins over the group token")

	project(1, "gone", time.Now().Unix()-1)
	_, ok = user(1)
	assert.False(t, ok, "an expired token gives none")

	_, err = actions_model.InsertVariable(ctx, 0, 27, "CI_DEPLOY_USER", "mine", "")
	require.NoError(t, err)
	v, _ = user(27)
	assert.Equal(t, "mine", v, "a user variable of the same name wins")
}

func TestDeployUserSkippedWhenPasswordUndecryptable(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.SecretKey, "fixture-secret-key")()
	ctx := t.Context()
	cleanupCtx := context.WithoutCancel(ctx)
	run := &actions_model.ActionRun{RepoID: 1, Ref: "refs/tags/v1"}
	key := &deploykey_model.DeployKey{RepoID: run.RepoID, KeyType: deploykey_model.KeyTypeToken, Name: deploytoken_model.ReservedName}
	require.True(t, db.Insert(ctx, key) == nil, "insert reserved key fixture")
	t.Cleanup(func() {
		_, err := db.DeleteByID[deploykey_model.DeployKey](cleanupCtx, key.ID)
		assert.True(t, err == nil, "remove reserved key fixture")
	})
	side := &deploytoken_model.Side{KeyID: key.ID, Username: "fixture-user", SecretEnc: "not-hex"}
	require.True(t, deploytoken_model.Insert(ctx, side) == nil, "insert malformed side fixture")
	t.Cleanup(func() {
		_, err := db.DeleteByID[deploytoken_model.Side](cleanupCtx, side.ID)
		assert.True(t, err == nil, "remove malformed side fixture")
	})

	vars, err := VariablesOfRun(ctx, run)
	require.True(t, err == nil && vars != nil, "variable resolution succeeds")
	_, ok := vars["CI_DEPLOY_USER"]
	assert.False(t, ok, "the undecryptable password suppresses the deploy user")
}
