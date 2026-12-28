// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package recovery

import (
	"testing"

	"gitea.dev/models/db"
	slithub_recovery_model "gitea.dev/models/slithub/recovery"
	user_model "gitea.dev/models/user"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Eligibility gate of EmergencySignIn: a wrong name, an inactive setup account and a setup account that is no longer
// a site administrator are refused before any code is consumed. The active administrator consumes exactly one code.
func TestEmergencyEligibility(t *testing.T) {
	setup := prepare(t)
	ctx := t.Context()
	codes, err := Generate(ctx, admin(t), false)
	require.NoError(t, err)
	require.NotEmpty(t, codes)

	unused := func() int64 {
		n, err := slithub_recovery_model.CountUnused(ctx, setup.ID)
		require.NoError(t, err)
		return n
	}
	before := unused()

	t.Run("wrong name is refused and consumes nothing", func(t *testing.T) {
		u, err := EmergencySignIn(ctx, "10.0.0.20:1", "not_the_setup_account", codes[0])
		assert.Error(t, err)
		assert.Nil(t, u)
		assert.Equal(t, before, unused())
	})

	t.Run("inactive setup account is refused and consumes nothing", func(t *testing.T) {
		_, err := db.GetEngine(ctx).ID(setup.ID).Cols("is_active").Update(&user_model.User{IsActive: false})
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := db.GetEngine(ctx).ID(setup.ID).Cols("is_active").Update(&user_model.User{IsActive: true})
			require.NoError(t, err)
		})
		u, err := EmergencySignIn(ctx, "10.0.0.21:1", "acme_admin", codes[0])
		assert.Error(t, err)
		assert.Nil(t, u)
		assert.Equal(t, before, unused())
	})

	t.Run("setup account that is no longer an administrator is refused and consumes nothing", func(t *testing.T) {
		_, err := db.GetEngine(ctx).ID(setup.ID).Cols("is_admin").Update(&user_model.User{IsAdmin: false})
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := db.GetEngine(ctx).ID(setup.ID).Cols("is_admin").Update(&user_model.User{IsAdmin: true})
			require.NoError(t, err)
		})
		u, err := EmergencySignIn(ctx, "10.0.0.22:1", "acme_admin", codes[0])
		assert.Error(t, err)
		assert.Nil(t, u)
		assert.Equal(t, before, unused())
	})

	// refusedWith changes one column of the setup user, expects the refusal and an untouched code count, and restores it.
	refusedWith := func(t *testing.T, col string, change, restore user_model.User, ip string) {
		_, err := db.GetEngine(ctx).ID(setup.ID).Cols(col).Update(&change)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := db.GetEngine(ctx).ID(setup.ID).Cols(col).Update(&restore)
			require.NoError(t, err)
		})
		u, err := EmergencySignIn(ctx, ip, "acme_admin", codes[0])
		assert.Error(t, err)
		assert.Nil(t, u)
		assert.Equal(t, before, unused())
	}

	t.Run("prohibited login is refused and consumes nothing", func(t *testing.T) {
		refusedWith(t, "prohibit_login", user_model.User{ProhibitLogin: true}, user_model.User{ProhibitLogin: false}, "10.0.0.24:1")
	})

	t.Run("non-local login source is refused and consumes nothing", func(t *testing.T) {
		refusedWith(t, "login_source", user_model.User{LoginSource: 7}, user_model.User{LoginSource: 0}, "10.0.0.25:1")
	})

	t.Run("organisation account is refused and consumes nothing", func(t *testing.T) {
		refusedWith(t, "type", user_model.User{Type: user_model.UserTypeOrganization}, user_model.User{Type: user_model.UserTypeIndividual}, "10.0.0.26:1")
	})

	t.Run("failed setup lookup is refused and consumes nothing", func(t *testing.T) {
		_, err := db.GetEngine(ctx).Where("1=1").Cols("user_id").Update(&slithub_recovery_model.Setup{UserID: 999999})
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := db.GetEngine(ctx).Where("1=1").Cols("user_id").Update(&slithub_recovery_model.Setup{UserID: setup.ID})
			require.NoError(t, err)
		})
		u, err := EmergencySignIn(ctx, "10.0.0.27:1", "acme_admin", codes[0])
		assert.Error(t, err)
		assert.Nil(t, u)
		assert.Equal(t, before, unused())
	})

	t.Run("eligibility lost between the first check and the transaction refuses and leaves the code unused", func(t *testing.T) {
		stale, err := user_model.GetUserByID(ctx, setup.ID) // the copy the first check saw: still eligible
		require.NoError(t, err)
		require.True(t, emergencyEligible(stale))
		_, err = db.GetEngine(ctx).ID(setup.ID).Cols("is_admin").Update(&user_model.User{IsAdmin: false})
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := db.GetEngine(ctx).ID(setup.ID).Cols("is_admin").Update(&user_model.User{IsAdmin: true})
			require.NoError(t, err)
		})
		err = consumeCode(ctx, stale, "10.0.0.28", codes[0], emergencyEligible)
		assert.ErrorIs(t, err, errRefused)
		assert.Equal(t, before, unused())
	})

	t.Run("active administrator setup account signs in and one code is consumed", func(t *testing.T) {
		u, err := EmergencySignIn(ctx, "10.0.0.23:1", "acme_admin", codes[0])
		require.NoError(t, err)
		require.NotNil(t, u)
		assert.Equal(t, setup.ID, u.ID)
		assert.Equal(t, before-1, unused())
	})
}

// TestUseCodeStaleSetupUser runs useCode with the copy of the setup user read before the account changed, as a request that passed the
// outer check does. It returns the error and the unused-code count, and asserts the refusal audit and window count.
func TestUseCodeStaleSetupUser(t *testing.T) {
	setup := prepare(t)
	ctx := t.Context()
	codes, err := Generate(ctx, admin(t), false)
	require.NoError(t, err)
	before, err := slithub_recovery_model.CountUnused(ctx, setup.ID)
	require.NoError(t, err)
	stale, err := user_model.GetUserByID(ctx, setup.ID)
	require.NoError(t, err)
	unused := func() int64 {
		n, err := slithub_recovery_model.CountUnused(ctx, setup.ID)
		require.NoError(t, err)
		return n
	}
	windowLen := func(addr string) int {
		window.Lock()
		defer window.Unlock()
		return len(window.m[slithub_ratelimit.ClientKey(nil, addr)])
	}

	t.Run("race: eligibility lost leaves refusal audit and window entry", func(t *testing.T) {
		require.True(t, emergencyEligible(stale))
		_, err := db.GetEngine(ctx).ID(setup.ID).Cols("is_admin").Update(&user_model.User{IsAdmin: false})
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := db.GetEngine(ctx).ID(setup.ID).Cols("is_admin").Update(&user_model.User{IsAdmin: true})
			require.NoError(t, err)
		})
		err = useCode(ctx, "10.0.0.30:1", stale, codes[0], emergencyEligible)
		assert.ErrorIs(t, err, slithub_recovery_model.ErrSetupPassword)
		assert.Equal(t, before, unused())
		assert.Empty(t, events(t, ActionCodeUse))
		assert.Len(t, events(t, ActionCodeRefuse), 1)
		assert.Equal(t, 1, windowLen("10.0.0.30:1"))
	})

	t.Run("setup user row gone inside the transaction is refused like a wrong code", func(t *testing.T) {
		refusals := len(events(t, ActionCodeRefuse))
		_, err := db.GetEngine(ctx).ID(setup.ID).Delete(new(user_model.User))
		require.NoError(t, err)
		err = useCode(ctx, "10.0.0.31:1", stale, codes[0], nil)
		assert.ErrorIs(t, err, slithub_recovery_model.ErrSetupPassword)
		assert.Equal(t, before, unused())
		assert.Empty(t, events(t, ActionCodeUse), "no success audit")
		assert.Len(t, events(t, ActionCodeRefuse), refusals+1)
		assert.Equal(t, 1, windowLen("10.0.0.31:1"))
	})
}

// A setup user whose ProhibitLogin is set between the outer check and the transaction is refused on the ordinary
// code form path (eligible nil) and the code stays unused.
func TestUseCodeProhibitLoginSetBeforeTx(t *testing.T) {
	setup := prepare(t)
	ctx := t.Context()
	codes, err := Generate(ctx, admin(t), false)
	require.NoError(t, err)
	before, err := slithub_recovery_model.CountUnused(ctx, setup.ID)
	require.NoError(t, err)
	stale, err := user_model.GetUserByID(ctx, setup.ID)
	require.NoError(t, err)
	require.False(t, stale.ProhibitLogin)
	_, err = db.GetEngine(ctx).ID(setup.ID).Cols("prohibit_login").Update(&user_model.User{ProhibitLogin: true})
	require.NoError(t, err)

	err = useCode(ctx, "10.0.0.32:1", stale, codes[0], nil)
	require.Error(t, err)
	assert.True(t, user_model.IsErrUserProhibitLogin(err), "got %v", err)
	n, err := slithub_recovery_model.CountUnused(ctx, setup.ID)
	require.NoError(t, err)
	assert.Equal(t, before, n)
	assert.Empty(t, events(t, ActionCodeUse))
}
