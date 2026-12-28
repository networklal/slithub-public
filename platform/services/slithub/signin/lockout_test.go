// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLockout(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u := load(t, 2)
	now := time.Unix(1_800_000_000, 0)
	defer test.MockVariableValue(&timeNow, func() time.Time { return now })()
	calls := 0
	check := func(_ context.Context, u *user_model.User, _, password string) (*user_model.User, error) {
		calls++
		if password == "right" {
			return u, nil
		}
		return nil, errors.New("wrong")
	}
	set(t, registry.KeyAuthLockoutAttempts, int64(3), registry.KeyAuthLockoutMinutes, int64(10))

	for range 3 {
		_, err := Authenticate(ctx, check, u, u.LoginName, "bad")
		assert.EqualError(t, err, "wrong")
	}
	assert.Equal(t, 1, events(t, ActionAccountLock))
	calls = 0
	_, err := Authenticate(ctx, check, u, u.LoginName, "right")
	assert.ErrorIs(t, err, ErrAccountLocked)
	assert.Zero(t, calls, "a locked account is not checked")
	lock, err := slithub_signin_model.GetLock(ctx, u.ID)
	require.NoError(t, err)
	assert.Zero(t, lock.Failures, "nothing is counted while locked")

	now = now.Add(11 * time.Minute)
	res, err := Authenticate(ctx, check, u, u.LoginName, "right")
	require.NoError(t, err)
	assert.Equal(t, u.ID, res.ID)
	lock, err = slithub_signin_model.GetLock(ctx, u.ID)
	require.NoError(t, err)
	assert.Nil(t, lock, "a success deletes the row")

	_, _ = Authenticate(ctx, check, u, u.LoginName, "bad")
	_, _ = Authenticate(ctx, check, u, u.LoginName, "right")
	_, _ = Authenticate(ctx, check, u, u.LoginName, "bad")
	_, _ = Authenticate(ctx, check, u, u.LoginName, "bad")
	_, err = Authenticate(ctx, check, u, u.LoginName, "right")
	require.NoError(t, err, "a success resets the count")

	set(t, registry.KeyAuthLockoutAttempts, int64(0))
	for range 5 {
		_, _ = Authenticate(ctx, check, u, u.LoginName, "bad")
	}
	lock, err = slithub_signin_model.GetLock(ctx, u.ID)
	require.NoError(t, err)
	assert.Nil(t, lock, "attempts 0 counts nothing")
}

// failParallel runs n failures of u at once; a call that meets an SQLite busy error is retried.
func failParallel(t *testing.T, u *user_model.User, n int, now time.Time) {
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			for try := 0; ; try++ {
				err := countFailure(t.Context(), u, 10, now)
				if err == nil {
					return
				}
				if try > 50 || !strings.Contains(strings.ToLower(err.Error()), "locked") && !strings.Contains(strings.ToLower(err.Error()), "busy") {
					t.Errorf("failure count: %v", err)
					return
				}
				time.Sleep(time.Duration(try+1) * time.Millisecond)
			}
		})
	}
	wg.Wait()
}

func TestLockoutParallelFailuresLockAtThreshold(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	set(t, registry.KeyAuthLockoutAttempts, int64(10), registry.KeyAuthLockoutMinutes, int64(10))
	now := time.Unix(1_800_000_000, 0)

	u := load(t, 2)
	failParallel(t, u, 9, now)
	lock, err := slithub_signin_model.GetLock(ctx, u.ID)
	require.NoError(t, err)
	assert.EqualValues(t, 9, lock.Failures)
	assert.Zero(t, lock.LockedUntilUnix)
	assert.Zero(t, events(t, ActionAccountLock))
	failParallel(t, u, 1, now)
	lock, _ = slithub_signin_model.GetLock(ctx, u.ID)
	assert.Positive(t, int64(lock.LockedUntilUnix))
	assert.Equal(t, 1, events(t, ActionAccountLock))

	u4 := load(t, 4)
	failParallel(t, u4, 30, now)
	lock, err = slithub_signin_model.GetLock(ctx, u4.ID)
	require.NoError(t, err)
	assert.Greater(t, int64(lock.LockedUntilUnix), now.Unix())
	assert.Equal(t, 2, events(t, ActionAccountLock), "exactly one lock event for the 30 parallel failures")
}

func TestLockoutMailOnLock(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	sent := captureMail(t)
	set(t, registry.KeyAuthLockoutAttempts, int64(2), registry.KeyAuthLockoutMinutes, int64(10))
	now := time.Unix(1_800_000_000, 0)
	u := load(t, 2)
	require.NoError(t, countFailure(ctx, u, 2, now))
	assert.Empty(t, *sent, "no mail before the lock")
	require.NoError(t, countFailure(ctx, u, 2, now))
	require.Len(t, *sent, 1, "the locking failure mails the owner")
	assert.Equal(t, u.EmailTo(), (*sent)[0].To)
	assert.Contains(t, (*sent)[0].Subject, "locked")

	u4 := load(t, 4)
	defer test.MockVariableValue(&setting.MailService, nil)()
	require.NoError(t, countFailure(ctx, u4, 1, now))
	assert.Len(t, *sent, 1, "no mail service: no mail")
	lock, err := slithub_signin_model.GetLock(ctx, u4.ID)
	require.NoError(t, err)
	assert.Positive(t, int64(lock.LockedUntilUnix), "the lock is set without mail")
}

// TestLockoutParallelFailuresLockOnceFreshRow is the proof of X7-06 under test-db -Pg: parallel first failures of a
// user without a row never fail on the duplicate insert. SQLite serializes writers and may answer busy.
func TestLockoutParallelFailuresLockOnceFreshRow(t *testing.T) {
	prepare(t)
	set(t, registry.KeyAuthLockoutAttempts, int64(1), registry.KeyAuthLockoutMinutes, int64(10))
	now := time.Unix(1_800_000_000, 0)
	u := load(t, 5)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			err := countFailure(t.Context(), u, 1, now)
			if err != nil && (!setting.Database.Type.IsSQLite3() ||
				!strings.Contains(strings.ToLower(err.Error()), "locked") && !strings.Contains(strings.ToLower(err.Error()), "busy")) {
				t.Errorf("failure count: %v", err)
			}
		})
	}
	wg.Wait()
	lock, err := slithub_signin_model.GetLock(t.Context(), u.ID)
	require.NoError(t, err)
	require.NotNil(t, lock)
	assert.Positive(t, int64(lock.LockedUntilUnix))
	assert.Equal(t, 1, events(t, ActionAccountLock))
}

// boundFinder is a source configuration that binds every directory name to account (nil: none).
type boundFinder struct {
	auth_model.ConfigBase
	account *user_model.User
}

func (boundFinder) FromDB([]byte) error   { return nil }
func (boundFinder) ToDB() ([]byte, error) { return nil, nil }

func (f boundFinder) SlithubBoundAccount(context.Context, string) (*user_model.User, error) {
	return f.account, nil
}

// TestAuthenticateSourceCountsBoundAccount (contract X13 4.11, SEC-X13a): failures typed under the directory name
// count against the bound account and lock it, even when the local account was renamed.
func TestAuthenticateSourceCountsBoundAccount(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u := load(t, 4)
	set(t, registry.KeyAuthLockoutAttempts, int64(3), registry.KeyAuthLockoutMinutes, int64(10))
	pass := false
	check := func(context.Context, *user_model.User, string, string) (*user_model.User, error) {
		if pass {
			return u, nil
		}
		return nil, errors.New("wrong")
	}
	src := &auth_model.Source{Cfg: &boundFinder{account: u}}
	for range 3 {
		_, err := AuthenticateSource(ctx, src, check, "dir-uid", "bad")
		require.Error(t, err)
	}
	lock, err := slithub_signin_model.GetLock(ctx, u.ID)
	require.NoError(t, err)
	require.NotNil(t, lock)
	assert.Greater(t, int64(lock.LockedUntilUnix), time.Now().Unix(), "BR-IAM-01-033 three failures lock the bound account")
	pass = true
	_, err = AuthenticateSource(ctx, src, check, "dir-uid", "right")
	assert.ErrorIs(t, err, ErrAccountLocked, "a locked account is refused on the directory name path")

	pass = false
	rows := func() int64 {
		n, err := db.GetEngine(ctx).Count(new(slithub_signin_model.SigninLock))
		require.NoError(t, err)
		return n
	}
	before := rows()
	_, err = AuthenticateSource(ctx, &auth_model.Source{Cfg: &boundFinder{}}, check, "nobody", "bad")
	require.Error(t, err)
	assert.Equal(t, before, rows(), "a finder without an account counts nothing")
}
