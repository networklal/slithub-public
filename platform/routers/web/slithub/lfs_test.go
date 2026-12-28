// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/lfsuser"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSaveRepoLFSLockedIgnoresForm: under a lock or a user switch a form with the marker and no box writes nothing.
func TestSaveRepoLFSLockedIgnoresForm(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.LFS.StartServer, true)()
	defer registry.Replace(nil)
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(slithub_setting_model.Setting))
	require.NoError(t, err)
	save := func(repoID int64) {
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repoID})
		require.NoError(t, repo.LoadOwner(t.Context()))
		ctx, _ := contexttest.MockContext(t, "POST /settings?slithub_lfs_form=1")
		contexttest.LoadUser(t, ctx, 2)
		assert.False(t, SaveRepoLFS(ctx, repo))
		assert.Empty(t, ctx.Flash.ErrorMsg)
	}
	// repository 3 belongs to organisation 3, which enforces "on" (the form without the box means "off")
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyLFSEnabled, Value: true, Locked: true}})
	save(3)
	_, err = lfsuser.SetOff(t.Context(), 2, 1, true)
	require.NoError(t, err)
	registry.Replace(nil)
	save(1) // repository 1 belongs to user2, whose switch is off
	unittest.AssertCount(t, new(slithub_setting_model.Setting), 0)
}
