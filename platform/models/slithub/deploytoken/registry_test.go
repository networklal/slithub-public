// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package deploytoken

import (
	"testing"
	"time"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	packages_model "gitea.dev/models/packages"
	"gitea.dev/models/perm"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// repository 1 and 2 belong to user 2 (R1 and R2 of one owner); user 5 owns repository 4.
func addRegistryToken(t *testing.T, repoID int64, name string, scopes []string, expires int64) int64 {
	mode, stored, err := ParseScopes(scopes)
	require.NoError(t, err)
	key, err := deploykey_model.AddDeployKeyToken(t.Context(), repoID, name, mode)
	require.NoError(t, err)
	require.NoError(t, Insert(t.Context(), &Side{KeyID: key.ID, Scopes: stored, ExpiresUnix: expires}))
	return key.ID
}

func addPackage(t *testing.T, ownerID int64, typ packages_model.Type, name string, repoID int64) *packages_model.Package {
	p, err := packages_model.TryInsertPackage(t.Context(), &packages_model.Package{OwnerID: ownerID, Type: typ, Name: name, LowerName: name})
	require.NoError(t, err)
	if repoID != 0 {
		require.NoError(t, packages_model.SetRepositoryLink(t.Context(), p.ID, repoID))
	}
	return p
}

func TestRegistryScopesParsed(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for scope, want := range map[string]registryScope{
		"read_package_registry":    {KindPackage, perm.AccessModeRead},
		"write_package_registry":   {KindPackage, perm.AccessModeWrite},
		"read_container_registry":  {KindContainer, perm.AccessModeRead},
		"write_container_registry": {KindContainer, perm.AccessModeWrite},
	} {
		mode, stored, err := ParseScopes([]string{scope})
		require.NoError(t, err, scope)
		assert.Equal(t, perm.AccessModeNone, mode, "a registry-only list gives no repository mode: %s", scope)
		assert.Equal(t, scope, stored)
		s, ok := RegistryScope(&Side{Scopes: stored}, want.kind)
		assert.True(t, ok, scope)
		assert.Equal(t, wantScope(want.mode), s, scope)
		other := KindContainer
		if want.kind == KindContainer {
			other = KindPackage
		}
		_, ok = RegistryScope(&Side{Scopes: stored}, other)
		assert.False(t, ok, "%s serves only its registry", scope)
	}
	mode, _, err := ParseScopes([]string{"read_repository", "write_container_registry"})
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeRead, mode)
	_, _, err = ParseScopes([]string{"bogus"})
	assert.ErrorContains(t, err, "scope_known")

	// a registry-only token row has mode none: no code access
	keyID := addRegistryToken(t, 1, "reg-only", []string{"read_package_registry"}, 0)
	key := unittest.AssertExistsAndLoadBean(t, &deploykey_model.DeployKey{ID: keyID})
	assert.Equal(t, perm.AccessModeNone, key.Mode)
}

func wantScope(m perm.AccessMode) auth_model.AccessTokenScope {
	if m >= perm.AccessModeWrite {
		return auth_model.AccessTokenScope(auth_model.AccessTokenScopeWritePackage)
	}
	return auth_model.AccessTokenScope(auth_model.AccessTokenScopeReadPackage)
}

func TestVirtualScopesMapToPackageRegistry(t *testing.T) {
	for scope, want := range map[string]perm.AccessMode{"read_virtual_registry": perm.AccessModeRead, "write_virtual_registry": perm.AccessModeWrite} {
		_, stored, err := ParseScopes([]string{scope})
		require.NoError(t, err, scope)
		s, ok := RegistryScope(&Side{Scopes: stored}, KindPackage)
		assert.True(t, ok, scope)
		assert.Equal(t, wantScope(want), s, scope)
		_, ok = RegistryScope(&Side{Scopes: stored}, KindContainer)
		assert.False(t, ok, scope)
	}
}

func TestRegistryModeGroupToken(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	tree(t)
	ctx := t.Context()
	key, err := NewGroupToken(ctx, 3, "g", perm.AccessModeNone, &Side{Scopes: "read_package_registry"})
	require.NoError(t, err)
	for _, owner := range []int64{3, 17, 19} {
		m, err := RegistryMode(ctx, key.ID, owner)
		require.NoError(t, err)
		assert.Equal(t, perm.AccessModeRead, m, "owner %d is the group or a subgroup", owner)
		for _, typ := range []packages_model.Type{packages_model.TypeGeneric, packages_model.TypeNpm, packages_model.TypeContainer, packages_model.TypeMaven} {
			ok, err := ProjectPackageAllowed(ctx, key.ID, owner, typ, "any", false)
			require.NoError(t, err)
			assert.True(t, ok, "a group token serves every format: %s", typ)
		}
	}
	for _, owner := range []int64{2, 6} {
		m, err := RegistryMode(ctx, key.ID, owner)
		require.NoError(t, err)
		assert.Equal(t, perm.AccessModeNone, m, "owner %d is outside the group", owner)
	}
	w, err := NewGroupToken(ctx, 3, "gw", perm.AccessModeNone, &Side{Scopes: "read_package_registry,write_container_registry"})
	require.NoError(t, err)
	m, err := RegistryMode(ctx, w.ID, 19)
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeWrite, m)
}

func TestProjectTokenLinksNewPackage(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	keyID := addRegistryToken(t, 1, "w", []string{"write_package_registry"}, 0)
	doer := user_model.NewDeployKeyUserWithKeyID(keyID)
	p := addPackage(t, 2, packages_model.TypeGeneric, "linked-new", 0)
	require.NoError(t, LinkPackage(ctx, doer, p, true))
	got := unittest.AssertExistsAndLoadBean(t, &packages_model.Package{ID: p.ID})
	assert.EqualValues(t, 1, got.RepoID)
	require.NoError(t, LinkPackage(ctx, doer, got, false), "an existing package of its repository passes")
	// a user and a group token leave the package as it is
	q := addPackage(t, 2, packages_model.TypeGeneric, "user-new", 0)
	require.NoError(t, LinkPackage(ctx, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}), q, true))
	g, err := NewGroupToken(ctx, 3, "g", perm.AccessModeNone, &Side{Scopes: "write_package_registry"})
	require.NoError(t, err)
	require.NoError(t, LinkPackage(ctx, user_model.NewDeployKeyUserWithKeyID(g.ID), q, true))
	assert.Zero(t, unittest.AssertExistsAndLoadBean(t, &packages_model.Package{ID: q.ID}).RepoID)
}

func TestProjectTokenRefusedOnForeignOrUnlinkedPackage(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	r1 := addRegistryToken(t, 1, "r1", []string{"write_package_registry"}, 0)
	r2read := addRegistryToken(t, 2, "r2", []string{"read_package_registry"}, 0)
	mine := addPackage(t, 2, packages_model.TypeGeneric, "mine", 1)
	addPackage(t, 2, packages_model.TypeGeneric, "unlinked", 0)
	for name, want := range map[string]bool{"mine": true, "unlinked": false, "missing": true} {
		ok, err := ProjectPackageAllowed(ctx, r1, 2, packages_model.TypeGeneric, name, true)
		require.NoError(t, err)
		assert.Equal(t, want, ok, name)
	}
	for name, want := range map[string]bool{"mine": false, "unlinked": false, "missing": false} {
		ok, err := ProjectPackageAllowed(ctx, r2read, 2, packages_model.TypeGeneric, name, false)
		require.NoError(t, err)
		assert.Equal(t, want, ok, "R2 read token on %s", name)
	}
	assert.ErrorIs(t, LinkPackage(ctx, user_model.NewDeployKeyUserWithKeyID(r2read), mine, false), ErrRefused)
}

func TestRegistryModeExpiredOrDeleted(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	live := addRegistryToken(t, 1, "live", []string{"write_container_registry"}, 0)
	old := addRegistryToken(t, 1, "old", []string{"write_container_registry"}, time.Now().Unix()-1)
	m, err := RegistryMode(ctx, live, 2)
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeWrite, m)
	u, scope, err := RegistryUser(ctx, live, KindContainer, time.Now())
	require.NoError(t, err)
	assert.EqualValues(t, user_model.DeployKeyUserID, u.ID)
	assert.EqualValues(t, auth_model.AccessTokenScopeWritePackage, scope)
	_, _, err = RegistryUser(ctx, live, KindPackage, time.Now())
	assert.ErrorIs(t, err, ErrRefused, "no package scope")

	m, err = RegistryMode(ctx, old, 2)
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeNone, m)
	_, _, err = RegistryUser(ctx, old, KindContainer, time.Now())
	assert.ErrorIs(t, err, ErrRefused)

	_, err = db.DeleteByID[deploykey_model.DeployKey](ctx, live)
	require.NoError(t, err)
	m, err = RegistryMode(ctx, live, 2)
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeNone, m)
	_, _, err = RegistryUser(ctx, live, KindContainer, time.Now())
	assert.ErrorIs(t, err, ErrRefused)
}

func TestOutsideReachRefusedEvenWherePublic(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	keyID := addRegistryToken(t, 1, "p", []string{"read_package_registry"}, 0)
	// user 4 is a public user: an anonymous read passes there, the token of user 2's repository gets none
	assert.True(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4}).Visibility.IsPublic())
	m, err := RegistryMode(ctx, keyID, 4)
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeNone, m)
	g, err := NewGroupToken(ctx, 3, "g", perm.AccessModeNone, &Side{Scopes: "read_package_registry"})
	require.NoError(t, err)
	m, err = RegistryMode(ctx, g.ID, 4)
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeNone, m)
}

// TestRegistryUserJWTIssueTime: X18a 4.1. A JWT is refused when it was issued at or before the regeneration second.
func TestRegistryUserJWTIssueTime(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	const regenerated = 1_800_000_000
	id := addRegistryToken(t, 1, "jwt-time", []string{"write_package_registry"}, 0)
	setRegenerated := func(v int64) {
		_, err := db.GetEngine(t.Context()).Where("key_id = ?", id).Cols("regenerated_unix").Update(&Side{RegeneratedUnix: v})
		require.NoError(t, err)
	}
	for name, c := range map[string]struct {
		regenerated, issued int64
		ok                  bool
	}{
		"never regenerated, issued":     {0, regenerated, true},
		"never regenerated, no nbf":     {0, 0, false},
		"issued before":                 {regenerated, regenerated - 1, false},
		"issued in the same second":     {regenerated, regenerated, false},
		"issued after":                  {regenerated, regenerated + 1, true},
		"regenerated, no nbf (refused)": {regenerated, 0, false},
	} {
		setRegenerated(c.regenerated)
		u, scope, err := RegistryUserJWT(t.Context(), id, KindPackage, time.Now(), c.issued)
		if !c.ok {
			require.ErrorIs(t, err, ErrRefused, name)
			assert.Nil(t, u, name)
			continue
		}
		require.NoError(t, err, name)
		wantUser, wantScope, err := RegistryUser(t.Context(), id, KindPackage, time.Now())
		require.NoError(t, err)
		assert.Equal(t, wantUser.ID, u.ID, name)
		assert.Equal(t, wantScope, scope, name)
	}
	_, _, err := RegistryUserJWT(t.Context(), id, KindContainer, time.Now(), regenerated+1)
	assert.ErrorIs(t, err, ErrRefused, "a token without a scope of the kind stays refused")
}
