// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"testing"

	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAllowRepoAdminRepoAdmins(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	// user2 owns repository 1; user4 is not its administrator
	_, err := Set(ctx, user(t, 2), repoScope(t, 1), registry.KeyLFSEnabled, false)
	require.NoError(t, err)
	_, err = Set(ctx, user(t, 4), repoScope(t, 1), registry.KeyLFSEnabled, true)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	_, err = Set(ctx, user(t, 2), repoScope(t, 1), registry.KeyPushFileBlockMB, float64(5))
	assert.ErrorIs(t, err, util.ErrPermissionDenied, "neither Copied nor RepoAdmins")

	// repository 3 belongs to organisation 3: under its lock a repository write is refused
	org := ScopeOfOrg(user(t, 3))
	_, err = Set(ctx, user(t, 1), org, registry.KeyLFSEnabled, false)
	require.NoError(t, err)
	_, err = Lock(ctx, user(t, 1), org, registry.KeyLFSEnabled)
	require.NoError(t, err)
	_, err = Set(ctx, user(t, 2), repoScope(t, 3), registry.KeyLFSEnabled, true)
	assert.ErrorIs(t, err, util.ErrAlreadyExist)
	assert.ErrorContains(t, err, "rule locked")
}
