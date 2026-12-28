// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"context"
	"errors"
	"testing"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func set(t *testing.T, kv ...any) {
	var vs []registry.Value
	for i := 0; i < len(kv); i += 2 {
		vs = append(vs, registry.Value{ScopeKind: registry.ScopeInstance, Key: kv[i].(string), Value: kv[i+1]})
	}
	registry.Replace(vs)
	t.Cleanup(func() { registry.Replace(nil) })
}

func TestTwoFactorRequiredEnforced(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})

	set(t, registry.KeyAuthTwofactorRequired, registry.TwofactorOff)
	assert.False(t, TwoFactorRequired(ctx, user))
	set(t, registry.KeyAuthTwofactorRequired, registry.TwofactorAll)
	assert.True(t, TwoFactorRequired(ctx, user))
	assert.True(t, TwoFactorEnforced(ctx, user), "grace 0 enforces at once")
	assert.False(t, TwoFactorRequired(ctx, nil))
	set(t, registry.KeyAuthTwofactorRequired, registry.TwofactorAdmins)
	assert.True(t, TwoFactorRequired(ctx, admin))
	assert.False(t, TwoFactorRequired(ctx, user))

	set(t, registry.KeyAuthTwofactorRequired, registry.TwofactorAll, registry.KeyAuthTwofactorGraceHours, int64(2))
	now := time.Unix(1_800_000_000, 0)
	defer test.MockVariableValue(&TimeNow, func() time.Time { return now })()
	assert.False(t, TwoFactorEnforced(ctx, user), "grace starts now")
	require.NoError(t, db.TruncateBeans(ctx, new(TwofactorGrace)))
	require.NoError(t, db.Insert(ctx, &TwofactorGrace{UserID: user.ID, StartedUnix: timeutil.TimeStamp(now.Add(-3 * time.Hour).Unix())}))
	assert.True(t, TwoFactorEnforced(ctx, user), "grace started 3 hours ago")
}

func TestResetGraceAndDeleteUserRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &TwofactorGrace{UserID: 5, StartedUnix: 1}))
	require.NoError(t, ResetGrace(ctx))
	n, err := db.GetEngine(ctx).Count(new(TwofactorGrace))
	require.NoError(t, err)
	assert.Zero(t, n)

	require.NoError(t, db.Insert(ctx, &Session{UserID: 7}))
	require.NoError(t, db.Insert(ctx, &SigninLock{UserID: 7, Failures: 1}))
	require.NoError(t, db.Insert(ctx, &TwofactorGrace{UserID: 7, StartedUnix: 1}))
	require.NoError(t, db.Insert(ctx, &Session{UserID: 8}))
	deleted, err := DeleteUserRows(ctx, 7)
	require.NoError(t, err)
	assert.EqualValues(t, 3, deleted)
	n, err = db.GetEngine(ctx).Count(new(Session))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
}

func TestAddFailure(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	for i := range 2 {
		locked, err := AddFailure(ctx, 9, 3, 100, 700)
		require.NoError(t, err)
		assert.False(t, locked, "failure %d", i+1)
	}
	locked, err := AddFailure(ctx, 9, 3, 100, 700)
	require.NoError(t, err)
	assert.True(t, locked, "the third failure locks")
	l, err := GetLock(ctx, 9)
	require.NoError(t, err)
	assert.Zero(t, l.Failures)
	assert.EqualValues(t, 700, l.LockedUntilUnix)

	locked, err = AddFailure(ctx, 9, 3, 200, 800)
	require.NoError(t, err)
	assert.False(t, locked, "nothing counts while locked")
	l, _ = GetLock(ctx, 9)
	assert.Zero(t, l.Failures)

	locked, err = AddFailure(ctx, 9, 3, 700, 1300)
	require.NoError(t, err)
	assert.False(t, locked)
	l, _ = GetLock(ctx, 9)
	assert.EqualValues(t, 1, l.Failures, "an ended lock restarts from 0")
	assert.Zero(t, l.LockedUntilUnix)
}

func TestRememberSignedIn(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	at, err := RememberSignedIn(ctx, 2, "tok")
	require.NoError(t, err)
	assert.Zero(t, at)
	require.NoError(t, InsertSession(ctx, &Session{UserID: 2, RememberTokenID: "tok", SignedInUnix: 500}))
	require.NoError(t, InsertSession(ctx, &Session{UserID: 2, RememberTokenID: "tok", SignedInUnix: 300}))
	require.NoError(t, InsertSession(ctx, &Session{UserID: 2, RememberTokenID: "tok"}))
	require.NoError(t, InsertSession(ctx, &Session{UserID: 3, RememberTokenID: "tok", SignedInUnix: 100}))
	at, err = RememberSignedIn(ctx, 2, "tok")
	require.NoError(t, err)
	assert.EqualValues(t, 300, at)
	at, err = RememberSignedIn(ctx, 2, "")
	require.NoError(t, err)
	assert.Zero(t, at, "no token, no copied time")
}

func TestCountFailureOnLockOnce(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	calls := 0
	onLock := func(context.Context) error { calls++; return nil }
	var locks int
	for range 5 {
		locked, err := CountFailure(ctx, 10, 3, 100, 700, onLock)
		require.NoError(t, err)
		if locked {
			locks++
		}
	}
	assert.Equal(t, 1, calls, "onLock runs once over five failures at threshold 3")
	assert.Equal(t, 1, locks)
}

func TestCountFailureOnLockErrorRollsBack(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	for range 2 {
		_, err := CountFailure(ctx, 11, 3, 100, 700, nil)
		require.NoError(t, err)
	}
	locked, err := CountFailure(ctx, 11, 3, 100, 700, func(context.Context) error { return errors.New("boom") })
	require.EqualError(t, err, "boom")
	assert.False(t, locked)
	l, err := GetLock(ctx, 11)
	require.NoError(t, err)
	assert.EqualValues(t, 2, l.Failures, "the row is as before the call")
	assert.Zero(t, l.LockedUntilUnix)
}
