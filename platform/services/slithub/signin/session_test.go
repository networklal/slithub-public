// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newToken(t *testing.T, id string, userID int64) {
	require.NoError(t, db.Insert(t.Context(), &auth_model.AuthToken{ID: id, TokenHash: "h", UserID: userID, ExpiresUnix: timeutil.TimeStampNow() + 1000}))
}

func newReq(cookie string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: setting.CookieRememberName, Value: cookie})
	}
	return req
}

func TestAllowSession(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u2, u3 := load(t, 2), load(t, 3)
	newToken(t, "own", u2.ID)
	newToken(t, "other", u3.ID)

	req := newReq("own:secret")
	sess := session.NewMockMemStore("a")
	assert.True(t, allow(t, req, sess, u2))
	id, ok := sess.Get(session.KeySlithubSessionID).(int64)
	require.True(t, ok)
	row, err := slithub_signin_model.GetSession(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "own", row.RememberTokenID)

	req2 := newReq("other:secret")
	sess2 := session.NewMockMemStore("b")
	assert.True(t, allow(t, req2, sess2, u2))
	row2, err := slithub_signin_model.GetSession(ctx, sess2.Get(session.KeySlithubSessionID).(int64))
	require.NoError(t, err)
	assert.Empty(t, row2.RememberTokenID, "a token of another user is not recorded")

	require.NoError(t, sess.Set(session.KeyUID, u3.ID))
	assert.False(t, allow(t, req, sess, u3), "a row of another user signs out")
	assert.Nil(t, sess.Get(session.KeySlithubSessionID))
	assert.Nil(t, sess.Get(session.KeyUID), "the uid goes with the key")

	require.NoError(t, sess2.Set(session.KeySlithubSessionID, int64(999999)))
	require.NoError(t, sess2.Set(session.KeyUID, u2.ID))
	assert.False(t, allow(t, req2, sess2, u2), "a missing row signs out")
	assert.Nil(t, sess2.Get(session.KeyUID), "a revoked session cannot re-register on its next request")

	now := time.Unix(1_800_000_000, 0)
	defer test.MockVariableValue(&timeNow, func() time.Time { return now })()
	sess3 := session.NewMockMemStore("c")
	assert.True(t, allow(t, newReq(""), sess3, u2))
	id3 := sess3.Get(session.KeySlithubSessionID).(int64)
	now = now.Add(10 * time.Second)
	assert.True(t, allow(t, newReq(""), sess3, u2))
	row3, _ := slithub_signin_model.GetSession(ctx, id3)
	assert.EqualValues(t, 1_800_000_000, row3.LastSeenUnix, "activity write throttled")
	now = now.Add(time.Minute)
	assert.True(t, allow(t, newReq(""), sess3, u2))
	row3, _ = slithub_signin_model.GetSession(ctx, id3)
	assert.EqualValues(t, 1_800_000_070, row3.LastSeenUnix)
}

func TestSessionCap(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u2 := load(t, 2)
	set(t, registry.KeySessionMaxPerUser, int64(2))
	newToken(t, "t1", u2.ID)
	require.NoError(t, slithub_signin_model.InsertSession(ctx, &slithub_signin_model.Session{UserID: u2.ID, RememberTokenID: "t1", LastSeenUnix: timeutil.TimeStampNow()}))
	_, err := db.GetEngine(ctx).Where("user_id = ?", u2.ID).Cols("created_unix").Update(&slithub_signin_model.Session{CreatedUnix: 1000})
	require.NoError(t, err)
	for _, name := range []string{"a", "b"} {
		require.True(t, allow(t, newReq(""), session.NewMockMemStore(name), u2))
	}
	_, total, err := ListSessions(ctx, u2, 0, db.ListOptions{})
	require.NoError(t, err)
	assert.EqualValues(t, 2, total)
	unittest.AssertNotExistsBean(t, &auth_model.AuthToken{ID: "t1"})
}

func TestRevokeSession(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u2, u3 := load(t, 2), load(t, 3)
	newToken(t, "t1", u2.ID)
	sess := session.NewMockMemStore("a")
	require.True(t, allow(t, newReq("t1:x"), sess, u2))
	id := sess.Get(session.KeySlithubSessionID).(int64)

	list, total, err := ListSessions(ctx, u2, id, db.ListOptions{})
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	assert.True(t, list[0].Current)
	assert.True(t, list[0].Remembered)

	assert.ErrorIs(t, RevokeSession(ctx, u3, id), util.ErrNotExist)
	require.NoError(t, RevokeSession(ctx, u2, id))
	assert.Equal(t, 1, events(t, ActionSessionRevoke))
	unittest.AssertNotExistsBean(t, &auth_model.AuthToken{ID: "t1"})
	assert.False(t, allow(t, newReq(""), sess, u2))
}

func TestRevokeUserSessions(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u2, u3 := load(t, 2), load(t, 3)
	newToken(t, "t2", u2.ID)
	require.True(t, allow(t, newReq(""), session.NewMockMemStore("a"), u2))
	require.True(t, allow(t, newReq(""), session.NewMockMemStore("b"), u2))

	_, err := RevokeUserSessions(ctx, u3, u2)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	n, err := RevokeUserSessions(ctx, load(t, 1), u2)
	require.NoError(t, err)
	assert.EqualValues(t, 2, n)
	unittest.AssertNotExistsBean(t, &auth_model.AuthToken{ID: "t2"})
	assert.Equal(t, 1, events(t, ActionUserSessionsRevoke))
}

func TestListSessionsPrunesIdle(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u2 := load(t, 2)
	require.NoError(t, slithub_signin_model.InsertSession(ctx, &slithub_signin_model.Session{UserID: u2.ID, LastSeenUnix: 1}))
	_, total, err := ListSessions(ctx, u2, 0, db.ListOptions{})
	require.NoError(t, err)
	assert.Zero(t, total)
	unittest.AssertNotExistsBean(t, &slithub_signin_model.Session{UserID: u2.ID})
}

func allow(t *testing.T, req *http.Request, sess session.Store, u *user_model.User) bool {
	t.Helper()
	ok, err := AllowSession(req, sess, u)
	require.NoError(t, err)
	return ok
}

func TestAllowSessionFailsClosed(t *testing.T) {
	prepare(t)
	u2 := load(t, 2)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()

	sess := session.NewMockMemStore("a")
	require.NoError(t, sess.Set(session.KeyUID, u2.ID))
	_, err := AllowSession(newReq("").WithContext(cancelled), sess, u2)
	assert.Error(t, err, "a register error is returned")
	assert.Equal(t, u2.ID, sess.Get(session.KeyUID))

	require.NoError(t, sess.Set(session.KeySlithubSessionID, int64(1)))
	_, err = AllowSession(newReq("").WithContext(cancelled), sess, u2)
	assert.Error(t, err, "a lookup error is returned")
	assert.Equal(t, int64(1), sess.Get(session.KeySlithubSessionID))
	assert.Equal(t, u2.ID, sess.Get(session.KeyUID))
}

func TestAllowSessionMaxLifetime(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u2 := load(t, 2)
	now := time.Unix(1_800_000_000, 0)
	defer test.MockVariableValue(&timeNow, func() time.Time { return now })()

	sess := session.NewMockMemStore("a")
	require.NoError(t, sess.Set(session.KeyUID, u2.ID))
	require.NoError(t, sess.Set(session.KeySlithubReauthUnix, now.Add(-2*time.Hour).Unix()))
	require.True(t, allow(t, newReq(""), sess, u2), "limit 0 is off")
	id := sess.Get(session.KeySlithubSessionID).(int64)
	row, err := slithub_signin_model.GetSession(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, now.Add(-2*time.Hour).Unix(), int64(row.SignedInUnix), "registered with the sign-in time")

	set(t, registry.KeySessionMaxLifetimeHours, int64(1))
	assert.False(t, allow(t, newReq(""), sess, u2))
	assert.Nil(t, sess.Get(session.KeySlithubSessionID))
	assert.Nil(t, sess.Get(session.KeyUID))
	unittest.AssertNotExistsBean(t, &slithub_signin_model.Session{ID: id})

	sess2 := session.NewMockMemStore("b")
	require.NoError(t, sess2.Set(session.KeySlithubReauthUnix, now.Add(-10*time.Minute).Unix()))
	assert.True(t, allow(t, newReq(""), sess2, u2), "a recent sign-in passes")
}

func TestRememberRestoreCannotOutliveMaxLifetime(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u2 := load(t, 2)
	now := time.Unix(1_800_000_000, 0)
	defer test.MockVariableValue(&timeNow, func() time.Time { return now })()
	newToken(t, "T", u2.ID)
	require.NoError(t, slithub_signin_model.InsertSession(ctx, &slithub_signin_model.Session{
		UserID: u2.ID, RememberTokenID: "T", LastSeenUnix: timeutil.TimeStamp(now.Unix()),
		SignedInUnix: timeutil.TimeStamp(now.Add(-2 * time.Hour).Unix()),
	}))
	set(t, registry.KeySessionMaxLifetimeHours, int64(1))

	sess := session.NewMockMemStore("r")
	require.NoError(t, sess.Set(session.KeyUID, u2.ID))
	assert.False(t, allow(t, newReq("T:x"), sess, u2), "the restored session copies the old sign-in time")
	assert.Nil(t, sess.Get(session.KeyUID))
	unittest.AssertNotExistsBean(t, &auth_model.AuthToken{ID: "T"})

	sess2 := session.NewMockMemStore("s")
	assert.False(t, allow(t, newReq(""), sess2, u2), "an unknown sign-in time fails closed while the limit is on")
}

// TestRegisterRecordsSignIn: a new session records one user_login event with its method (D-50, BR-GOV-02-002 #1).
func TestRegisterRecordsSignIn(t *testing.T) {
	t.Run("BR-ADMIN-07-001 #9 one sign-in writes one user_login event with its method", func(t *testing.T) {
		prepare(t)
		u2 := load(t, 2)
		sess := session.NewMockMemStore("s16")
		require.NoError(t, sess.Set(session.KeySlithubReauthUnix, time.Now().Unix()))
		assert.True(t, allow(t, newReq(""), sess, u2))
		assert.True(t, allow(t, newReq(""), sess, u2)) // the same session records nothing more
		var evs []*audit_model.Event
		require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", ActionUserLogin).Find(&evs))
		require.Len(t, evs, 1)
		assert.Equal(t, u2.ID, evs[0].ScopeID)
		assert.Equal(t, "password", audit_model.DecodeMetadata(evs[0].Metadata)["method"], "top-level metadata key, not under after")
		n, err := db.GetEngine(t.Context()).Where("action = ?", ActionUserSignIn).Count(new(audit_model.Event))
		require.NoError(t, err)
		assert.Zero(t, n, "no user_signin event")
	})
}

// TestEndSessionDeletesSSORow (contract X13 4.10, D-105): signing out deletes the SSO session row of the session's keys.
func TestEndSessionDeletesSSORow(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	const src = 9401
	require.NoError(t, slithub_ssoenforce_model.UpsertSession(ctx, 2, src, int64(timeutil.TimeStampNow())+3600))
	sess := session.NewMockMemStore("x13")
	require.NoError(t, sess.Set(session.KeySlithubSSOUID, int64(2)))
	require.NoError(t, sess.Set(session.KeySlithubSSOSource, int64(src)))
	EndSession(ctx, sess)
	active, err := slithub_ssoenforce_model.ActiveSession(ctx, 2, []int64{src}, 0)
	require.NoError(t, err)
	assert.False(t, active, "BR-IAM-03-005 the SSO session row is gone after sign-out")
}

// ssoRows counts the user's slithub_sso_session rows (contract X16 4.2).
func ssoRows(t *testing.T, uid int64) int64 {
	t.Helper()
	n, err := db.GetEngine(t.Context()).Where("user_id = ?", uid).Count(new(slithub_ssoenforce_model.Session))
	require.NoError(t, err)
	return n
}

// TestMaxLifetimeEndsSSORow: BR-IAM-03-005 the maximum session lifetime ends the SSO session row and the session's
// SSO keys (contract X16 4.2 (a), X15-14).
func TestMaxLifetimeEndsSSORow(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u2 := load(t, 2)
	now := time.Unix(1_800_000_000, 0)
	defer test.MockVariableValue(&timeNow, func() time.Time { return now })()
	const src = 9402
	require.NoError(t, slithub_ssoenforce_model.UpsertSession(ctx, u2.ID, src, now.Unix()+3600))

	sess := session.NewMockMemStore("x16a")
	require.NoError(t, sess.Set(session.KeyUID, u2.ID))
	require.NoError(t, sess.Set(session.KeySlithubReauthUnix, now.Add(-2*time.Hour).Unix()))
	require.NoError(t, sess.Set(session.KeySlithubSSOUID, u2.ID))
	require.NoError(t, sess.Set(session.KeySlithubSSOSource, int64(src)))
	require.NoError(t, sess.Set(session.KeySlithubSSOUntil, now.Unix()+3600))
	set(t, registry.KeySessionMaxLifetimeHours, int64(1))
	assert.False(t, allow(t, newReq(""), sess, u2))
	assert.Zero(t, ssoRows(t, u2.ID))
	assert.Nil(t, sess.Get(session.KeySlithubSSOUID))
	assert.Nil(t, sess.Get(session.KeySlithubSSOSource))
	assert.Nil(t, sess.Get(session.KeySlithubSSOUntil))
}

// TestRevokeSessionEndsSSORow: BR-IAM-03-005 revoking a web session deletes the user's SSO session rows (4.2 (b)).
func TestRevokeSessionEndsSSORow(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u2 := load(t, 2)
	sess := session.NewMockMemStore("x16b")
	require.True(t, allow(t, newReq(""), sess, u2))
	id := sess.Get(session.KeySlithubSessionID).(int64)
	require.NoError(t, slithub_ssoenforce_model.UpsertSession(ctx, u2.ID, 9403, int64(timeutil.TimeStampNow())+3600))
	require.NoError(t, slithub_ssoenforce_model.UpsertSession(ctx, 4, 9403, int64(timeutil.TimeStampNow())+3600))

	require.NoError(t, RevokeSession(ctx, u2, id))
	assert.Zero(t, ssoRows(t, u2.ID))
	assert.EqualValues(t, 1, ssoRows(t, 4), "another user's row stays")
}

// TestRevokeUserSessionsEndsSSORows: BR-IAM-03-005 revoking all sessions of a user deletes his SSO session rows.
func TestRevokeUserSessionsEndsSSORows(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u2 := load(t, 2)
	require.True(t, allow(t, newReq(""), session.NewMockMemStore("x16c"), u2))
	require.NoError(t, slithub_ssoenforce_model.UpsertSession(ctx, u2.ID, 9404, int64(timeutil.TimeStampNow())+3600))
	require.NoError(t, slithub_ssoenforce_model.UpsertSession(ctx, u2.ID, 9405, int64(timeutil.TimeStampNow())+3600))

	_, err := RevokeUserSessions(ctx, load(t, 1), u2)
	require.NoError(t, err)
	assert.Zero(t, ssoRows(t, u2.ID))
}

// BR-IAM-01-001 #3: the row of a passkey sign-in is marked, the mark is used once.
func TestRegisterMarksPasskey(t *testing.T) {
	prepare(t)
	u2 := load(t, 2)
	req := newReq("")
	sess := session.NewMockMemStore("p")
	require.NoError(t, sess.Set(session.KeyUID, u2.ID))
	require.NoError(t, sess.Set(session.KeySlithubPasskey, true))
	require.True(t, allow(t, req, sess, u2))
	assert.Nil(t, sess.Get(session.KeySlithubPasskey), "the mark is used once")
	first, ok := sess.Get(session.KeySlithubSessionID).(int64)
	require.True(t, ok)

	// the same browser session signs in again, without a passkey
	require.NoError(t, sess.Delete(session.KeySlithubSessionID))
	require.NoError(t, sess.Delete(session.KeyUID))
	require.True(t, allow(t, req, sess, u2))
	second, ok := sess.Get(session.KeySlithubSessionID).(int64)
	require.True(t, ok)

	list, _, err := ListSessions(t.Context(), u2, 0, db.ListOptions{})
	require.NoError(t, err)
	passkey := map[int64]bool{}
	for _, s := range list {
		passkey[s.ID] = s.Passkey
	}
	assert.Equal(t, map[int64]bool{first: true, second: false}, passkey)
}
