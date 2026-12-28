// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/translation"
	"gitea.dev/modules/util"
	"gitea.dev/services/mailer"
	sender_service "gitea.dev/services/mailer/sender"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// captureMail turns the mail service on and collects queued messages.
func captureMail(t *testing.T) *[]*sender_service.Message {
	translation.InitLocales(t.Context())
	var sent []*sender_service.Message
	t.Cleanup(test.MockVariableValue(&setting.MailService, &setting.Mailer{FromEmail: "noreply@example.com"}))
	t.Cleanup(test.MockVariableValue(&mailer.SendAsync, func(msgs ...*sender_service.Message) { sent = append(sent, msgs...) }))
	return &sent
}

func lockUser(t *testing.T, id int64, failures int64, until time.Time) {
	require.NoError(t, slithub_signin_model.DeleteLock(t.Context(), id))
	require.NoError(t, db.Insert(t.Context(), &slithub_signin_model.SigninLock{UserID: id, Failures: failures, LockedUntilUnix: timeutil.TimeStamp(until.Unix())}))
}

func lastEvent(t *testing.T, action audit_model.Action) *audit_model.Event {
	e := &audit_model.Event{}
	has, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Desc("id").Get(e)
	require.NoError(t, err)
	require.True(t, has, action)
	return e
}

func TestUnlock(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	sent := captureMail(t)
	admin, u := load(t, 1), load(t, 2)

	assert.ErrorIs(t, Unlock(ctx, u, u), util.ErrPermissionDenied)
	assert.ErrorIs(t, Unlock(ctx, admin, u), ErrNotLocked)
	lockUser(t, u.ID, 0, time.Now().Add(-time.Minute))
	assert.ErrorIs(t, Unlock(ctx, admin, u), ErrNotLocked, "an ended lock is not a lock")
	assert.Zero(t, events(t, ActionAccountUnlock))

	lockUser(t, u.ID, 0, time.Now().Add(time.Hour))
	_, locked, err := LockedUntil(ctx, u)
	require.NoError(t, err)
	assert.True(t, locked)
	require.NoError(t, Unlock(ctx, admin, u))
	l, err := slithub_signin_model.GetLock(ctx, u.ID)
	require.NoError(t, err)
	assert.Nil(t, l, "the row is deleted")
	assert.Equal(t, 1, events(t, ActionAccountUnlock))
	e := lastEvent(t, ActionAccountUnlock)
	assert.Equal(t, admin.ID, e.ActorID)
	assert.Contains(t, e.Metadata, "locked_until")
	require.Len(t, *sent, 1)
	assert.Equal(t, u.EmailTo(), (*sent)[0].To)
}

func TestRestoreAccess(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	sent := captureMail(t)
	admin, u := load(t, 1), load(t, 24)

	_, err := RestoreAccess(ctx, u, u)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)

	lockUser(t, u.ID, 0, time.Now().Add(time.Hour))
	restored, err := RestoreAccess(ctx, admin, u)
	require.NoError(t, err)
	assert.True(t, restored)
	has, err := auth_model.HasTwoFactorOrWebAuthn(ctx, u.ID)
	require.NoError(t, err)
	assert.False(t, has, "every factor is removed")
	l, err := slithub_signin_model.GetLock(ctx, u.ID)
	require.NoError(t, err)
	assert.Nil(t, l, "the lock is removed")
	assert.Equal(t, 1, events(t, audit_model.UserTwoFactorDisable))
	assert.Equal(t, admin.ID, lastEvent(t, audit_model.UserTwoFactorDisable).ActorID)
	require.Len(t, *sent, 1)

	restored, err = RestoreAccess(ctx, admin, u)
	require.NoError(t, err)
	assert.False(t, restored, "nothing to restore")
	assert.Equal(t, 1, events(t, audit_model.UserTwoFactorDisable))
	assert.Len(t, *sent, 1)
}

func TestReleaseEmail(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin, u := load(t, 1), load(t, 2)
	defer test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.org")()

	assert.ErrorIs(t, ReleaseEmail(ctx, u, u, "user2@example.com"), util.ErrPermissionDenied)
	assert.ErrorIs(t, ReleaseEmail(ctx, admin, u, "user1@example.com"), util.ErrNotExist, "an address of another account")
	assert.ErrorIs(t, ReleaseEmail(ctx, admin, u, u.GetPlaceholderEmail()), util.ErrInvalidArgument)

	require.NoError(t, ReleaseEmail(ctx, admin, u, "user2-2@example.com"))
	_, err := user_model.GetEmailAddressByEmail(ctx, "user2-2@example.com")
	assert.ErrorIs(t, err, util.ErrNotExist, "the secondary address is deleted")
	assert.Equal(t, 1, events(t, ActionEmailRelease))

	require.NoError(t, ReleaseEmail(ctx, admin, u, "user2@example.com"))
	u = load(t, 2)
	assert.Equal(t, u.GetPlaceholderEmail(), u.Email, "the primary is replaced by the placeholder")
	_, err = user_model.GetEmailAddressByEmail(ctx, "user2@example.com")
	assert.ErrorIs(t, err, util.ErrNotExist, "the released address is free")
	assert.Equal(t, 2, events(t, ActionEmailRelease))
	assert.Equal(t, admin.ID, lastEvent(t, ActionEmailRelease).ActorID)
}

// TestRestoreAccessKeepsCounterOnlyRow: a counter-only row is not reset without the disable event (X10-18).
func TestRestoreAccessKeepsCounterOnlyRow(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin, u := load(t, 1), load(t, 2)
	require.NoError(t, slithub_signin_model.DeleteLock(ctx, u.ID))
	require.NoError(t, db.Insert(ctx, &slithub_signin_model.SigninLock{UserID: u.ID, Failures: 3}))
	restored, err := RestoreAccess(ctx, admin, u)
	require.NoError(t, err)
	assert.False(t, restored)
	l, err := slithub_signin_model.GetLock(ctx, u.ID)
	require.NoError(t, err)
	require.NotNil(t, l, "the row stays")
	assert.EqualValues(t, 3, l.Failures)
	assert.Zero(t, events(t, audit_model.UserTwoFactorDisable))
}
