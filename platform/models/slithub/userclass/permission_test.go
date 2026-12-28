// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package userclass_test

import (
	"context"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	perm_model "gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAuditorNeverWrite: the floor gives read on every repository and never write or admin (026 #1, #2).
func TestAuditorNeverWrite(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	aud := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, aud.ID, true))
	t.Cleanup(func() { _, _ = slithub_userclass_model.DeleteRow(context.Background(), aud.ID) })

	// private personal (2), private on private org (41), public on limited org (38), private on limited org (39)
	for _, id := range []int64{2, 41, 38, 39} {
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})
		perm, err := access_model.GetIndividualUserRepoPermission(ctx, repo, aud)
		require.NoError(t, err)
		assert.Equal(t, perm_model.AccessModeRead, perm.AccessMode, "repo %d", id)
		assert.False(t, perm.IsAdmin(), "repo %d", id)
		assert.True(t, perm.CanRead(unit.TypeCode), "repo %d", id)
		for _, u := range unit.AllRepoUnitTypes {
			assert.False(t, perm.CanWrite(u), "repo %d unit %v", id, u)
		}
	}
	for _, id := range []int64{2, 41, 39} {
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})
		base, err := access_model.GetIndividualUserRepoPermission(slithub_userclass_model.WithoutAuditorRead(ctx), repo, aud)
		require.NoError(t, err)
		assert.False(t, base.CanRead(unit.TypeCode), "repo %d without the class", id)
	}

	// public repository of a private organisation where the auditor is a write collaborator: write stays
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 40})
	perm, err := access_model.GetIndividualUserRepoPermission(ctx, repo, aud)
	require.NoError(t, err)
	assert.True(t, perm.CanWrite(unit.TypeCode))
	assert.False(t, perm.IsAdmin())
}

// TestAuditorWithoutTwoFactorBlockedByOrgRequirement (A-131 D-75): no auditor floor in an organisation whose
// two-factor requirement the auditor fails, on both return paths of the resolver.
func TestAuditorWithoutTwoFactorBlockedByOrgRequirement(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	t.Cleanup(func() { registry.Replace(nil) })
	require2FA := func(orgID int64) {
		registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: orgID, Key: registry.KeyAuthOrgTwofactorRequired, Value: true}})
	}
	read := func(repoID, userID int64) access_model.Permission {
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repoID})
		u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: userID})
		perm, err := access_model.GetIndividualUserRepoPermission(ctx, repo, u)
		require.NoError(t, err)
		return perm
	}
	auditor := func(id int64) {
		require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, id, true))
		t.Cleanup(func() { _, _ = slithub_userclass_model.DeleteRow(context.Background(), id) })
	}
	twoFactor := func(uid int64) {
		require.NoError(t, db.Insert(ctx, &auth_model.TwoFactor{UID: uid}))
		t.Cleanup(func() { _, _ = db.GetEngine(context.Background()).Where("uid = ?", uid).Delete(new(auth_model.TwoFactor)) })
	}

	// (a) public organisation: the block of the member path
	{
		registry.Replace(nil)
		p0 := read(3, 5)
		require.False(t, p0.CanRead(unit.TypeCode), "user 5 has no access to repo 3")
		auditor(5)
		assert.Equal(t, perm_model.AccessModeRead, read(3, 5).AccessMode)
		require2FA(3)
		p := read(3, 5)
		assert.Equal(t, perm_model.AccessModeNone, p.AccessMode)
		assert.False(t, p.CanRead(unit.TypeCode))
		twoFactor(5)
		assert.Equal(t, perm_model.AccessModeRead, read(3, 5).AccessMode)
	}

	// (b) private organisation, not a member: the early visibility return
	{
		registry.Replace(nil)
		assert.Equal(t, perm_model.AccessModeNone, read(41, 4).AccessMode)
		auditor(4)
		assert.Equal(t, perm_model.AccessModeRead, read(41, 4).AccessMode, "floor after the visibility return")
		require2FA(23)
		p := read(41, 4)
		assert.Equal(t, perm_model.AccessModeNone, p.AccessMode)
		assert.False(t, p.CanRead(unit.TypeCode))
		twoFactor(4)
		assert.Equal(t, perm_model.AccessModeRead, read(41, 4).AccessMode)
	}
}
