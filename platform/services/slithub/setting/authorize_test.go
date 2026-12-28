// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"testing"

	slithub_setting_model "gitea.dev/models/slithub/setting"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAdminOnly needs no database: the instance branch of authorize and refuseAdminOnly read no rows; the
// owner case is the nil error that authorizeScope returns for an organisation owner (D7, A-12).
func TestAdminOnly(t *testing.T) {
	admin, owner := &user_model.User{ID: 1, IsAdmin: true}, &user_model.User{ID: 2}
	const msg = "repo.max_creation: rule admin_only: set by site administrators only"
	for _, c := range []struct {
		name    string
		doer    *user_model.User
		key     string
		o       op
		scopeOK error // result of the scope check
		wantErr error
		wantMsg string
	}{
		{"admin writes", admin, registry.KeyRepoMaxCreation, opWrite, nil, nil, ""},
		{"admin locks", admin, registry.KeyRepoMaxCreation, opLock, nil, nil, ""},
		{"owner writes", owner, registry.KeyRepoMaxCreation, opWrite, nil, util.ErrPermissionDenied, msg},
		{"owner locks", owner, registry.KeyRepoMaxCreation, opLock, util.ErrPermissionDenied, util.ErrPermissionDenied, msg},
		{"owner reads", owner, registry.KeyRepoMaxCreation, opRead, nil, nil, ""},
		{"owner cannot see scope", owner, registry.KeyRepoMaxCreation, opWrite, util.ErrNotExist, util.ErrNotExist, ""},
		{"owner writes other key", owner, registry.KeyAuditViewWindowDays, opWrite, nil, nil, ""},
		{"owner writes unknown key", owner, "no.such", opWrite, nil, nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := refuseAdminOnly(c.doer, c.key, c.o, c.scopeOK)
			if c.wantErr == nil {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, c.wantErr)
			if c.wantMsg != "" {
				assert.EqualError(t, err, c.wantMsg)
			}
		})
	}

	for _, o := range []op{opWrite, opLock} {
		_, err := authorize(t.Context(), admin, ScopeInstance(), registry.KeyRepoMaxCreation, o)
		assert.NoError(t, err)
		_, err = authorize(t.Context(), owner, ScopeInstance(), registry.KeyRepoMaxCreation, o)
		assert.ErrorIs(t, err, util.ErrPermissionDenied)
		assert.EqualError(t, err, msg)
	}
}

// TestAdminOnlyOrgOwner is the database form: the owner of org3 is refused at org and repo scope.
func TestAdminOnlyOrgOwner(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	owner, org := user(t, 2), user(t, 3)
	_, err := Set(ctx, owner, ScopeOfOrg(org), registry.KeyRepoMaxCreation, float64(0))
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.ErrorContains(t, err, "rule admin_only")
	assert.ErrorContains(t, Unset(ctx, owner, ScopeOfOrg(org), registry.KeyRepoMaxCreation), "rule admin_only")
	_, err = Set(ctx, user(t, 1), ScopeOfOrg(org), registry.KeyRepoMaxCreation, float64(2))
	require.NoError(t, err)
}

// TestLockRecheckInTx: a lock row committed without a cache reload is still seen by Set (review, race).
func TestLockRecheckInTx(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	require.NoError(t, slithub_setting_model.Upsert(ctx, &slithub_setting_model.Setting{
		ScopeKind: string(registry.ScopeInstance), SettingKey: viewKey, Value: "90", Locked: true,
	}))
	_, err := Set(ctx, user(t, 2), ScopeOfOrg(user(t, 3)), viewKey, float64(7))
	assert.ErrorIs(t, err, util.ErrAlreadyExist)
	assert.ErrorContains(t, err, "rule locked")
}
