// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package adminmode_test

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_adminmode_model "gitea.dev/models/slithub/adminmode"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	"gitea.dev/services/slithub/adminmode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{
		new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor),
		new(slithub_userclass_model.UserClass), new(slithub_adminmode_model.AdminMode), new(slithub_adminmode_model.AdminSession), new(slithub_adminmode_model.BlockMessage),
	} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
}

func events(t *testing.T, a audit_model.Action) []*audit_model.Event {
	var evs []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(a)).OrderBy("id").Find(&evs))
	return evs
}

func reload(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func status(t *testing.T, err error) int {
	e, ok := err.(*adminmode.Error)
	require.True(t, ok, "%v", err)
	return e.Status
}

func locked(u *user_model.User) *user_model.User {
	c := *u
	c.IsAdmin = false
	return &c
}

func TestSetModeRefusesAuditorAndNonAdmin(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	assert.Equal(t, http.StatusForbidden, status(t, adminmode.SetMode(ctx, reload(t, 2), true, true)))
	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, 1, true))
	err := adminmode.SetMode(ctx, reload(t, 1), true, true)
	assert.Equal(t, http.StatusForbidden, status(t, err))
	assert.ErrorContains(t, err, "admin_mode: rule auditor")
}

func TestSetModeLeaveNeedsMayLeave(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := reload(t, 1)
	require.NoError(t, adminmode.SetMode(ctx, admin, true, false)) // turning on needs no session (D6)
	err := adminmode.SetMode(ctx, locked(admin), false, false)
	assert.ErrorContains(t, err, "admin_mode: rule session")
	require.NoError(t, slithub_adminmode_model.OpenSession(ctx, 1, 77, time.Now()))
	require.NoError(t, adminmode.SetMode(ctx, admin, false, true))
	on, err := slithub_adminmode_model.ModeEnabled(ctx, 1)
	require.NoError(t, err)
	assert.False(t, on)
	_, has, err := slithub_adminmode_model.SessionStart(ctx, 1, 77)
	require.NoError(t, err)
	assert.False(t, has, "leaving deletes the sessions")
}

func TestSetModeAudited(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := reload(t, 1)
	require.NoError(t, adminmode.SetMode(ctx, admin, true, true))
	require.NoError(t, adminmode.SetMode(ctx, admin, true, true)) // unchanged: no event
	evs := events(t, adminmode.ActionAdminModeSet)
	require.Len(t, evs, 1)
	assert.Contains(t, evs[0].Metadata, `"enabled":false`)
	assert.Contains(t, evs[0].Metadata, `"enabled":true`)
}

func TestSetBlockMessageRefusesAuditor(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	assert.Equal(t, http.StatusForbidden, status(t, adminmode.SetBlockMessage(ctx, reload(t, 2), reload(t, 4), "x")))
	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, 1, true))
	assert.ErrorContains(t, adminmode.SetBlockMessage(ctx, reload(t, 1), reload(t, 4), "x"), "block_message: rule auditor")
}

func TestSetBlockMessageLength(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	require.NoError(t, adminmode.SetBlockMessage(ctx, reload(t, 1), reload(t, 4), strings.Repeat("é", 500)))
	err := adminmode.SetBlockMessage(ctx, reload(t, 1), reload(t, 4), strings.Repeat("a", 501))
	assert.Equal(t, http.StatusUnprocessableEntity, status(t, err))
	assert.ErrorContains(t, err, "block_message: rule length")
}

func TestSetBlockMessageAudited(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin, u := reload(t, 1), reload(t, 4)
	require.NoError(t, adminmode.SetBlockMessage(ctx, admin, u, "  call the help desk "))
	require.NoError(t, adminmode.SetBlockMessage(ctx, admin, u, "call the help desk")) // unchanged
	assert.Equal(t, "call the help desk", adminmode.BlockMessage(ctx, 4))
	require.NoError(t, adminmode.SetBlockMessage(ctx, admin, u, ""))
	assert.Empty(t, adminmode.BlockMessage(ctx, 4))
	evs := events(t, adminmode.ActionBlockMessageSet)
	require.Len(t, evs, 2)
	for _, ev := range evs { // lengths and a changed flag, never the text (X13 4.14, D-115)
		assert.NotContains(t, ev.Metadata, "help desk", "BR-IAM-06-010 the audit holds no message text")
		assert.Contains(t, ev.Metadata, `"message_changed":true`)
	}
	assert.Contains(t, evs[0].Metadata, `"length":0`)
	assert.Contains(t, evs[0].Metadata, `"length":18`)
}

// TestSetModeConcurrentToggles (X13 4.4, A-102): the row lock makes the before value true under concurrent toggles.
func TestSetModeConcurrentToggles(t *testing.T) {
	if setting.Database.Type.IsSQLite3() {
		t.Skip("needs a database with row locks (build/slice.ps1 test-db)")
	}
	prepare(t)
	ctx := t.Context()
	admin := reload(t, 1)
	both := func(enabled bool) {
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = adminmode.SetMode(ctx, admin, enabled, true)
			}()
		}
		wg.Wait()
		for _, err := range errs {
			require.NoError(t, err)
		}
	}
	both(true)
	evs := events(t, adminmode.ActionAdminModeSet)
	require.Len(t, evs, 1, "BR-IAM-06-018 SetMode records the true before value under two concurrent toggles")
	assert.Contains(t, evs[0].Metadata, `"enabled":false`)
	both(false)
	evs = events(t, adminmode.ActionAdminModeSet)
	require.Len(t, evs, 2)
	assert.Contains(t, evs[1].Metadata, `"enabled":true`)
}

func TestEnterNoopWhenModeOff(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	sess := session.NewMockMemStore("s")
	require.NoError(t, sess.Set(session.KeySlithubSessionID, int64(9)))
	require.NoError(t, adminmode.Enter(ctx, reload(t, 1), sess))
	_, has, err := slithub_adminmode_model.SessionStart(ctx, 1, 9)
	require.NoError(t, err)
	assert.False(t, has)
	assert.Empty(t, events(t, adminmode.ActionSessionOpen))
}

func TestRefuseAdminScopeWhenLocked(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := reload(t, 1)
	require.NoError(t, slithub_adminmode_model.SetModeRow(ctx, 1, true))
	assert.ErrorIs(t, adminmode.RefuseAdminScope(ctx, locked(admin), auth_model.AccessTokenScopeWriteAdmin), util.ErrPermissionDenied)
	assert.ErrorIs(t, adminmode.RefuseAdminScope(ctx, locked(admin), auth_model.AccessTokenScopeAll), util.ErrPermissionDenied)
	require.NoError(t, adminmode.RefuseAdminScope(ctx, locked(admin), auth_model.AccessTokenScopeWriteUser))
	require.NoError(t, adminmode.RefuseAdminScope(ctx, admin, auth_model.AccessTokenScopeWriteAdmin))
	require.NoError(t, adminmode.RefuseAdminScope(ctx, reload(t, 2), auth_model.AccessTokenScopeWriteAdmin))
}

// TestSetModeAndOpenSessionTakeUserRowLock: BR-IAM-06-018 SetMode and OpenSession take the user row lock (contract
// X16 4.12, A-102): while another transaction holds LockUser of the user, neither returns.
func TestSetModeAndOpenSessionTakeUserRowLock(t *testing.T) {
	if setting.Database.Type.IsSQLite3() {
		t.Skip("needs a database with row locks (build/slice.ps1 test-db -Pg)")
	}
	prepare(t)
	ctx := t.Context()
	admin := reload(t, 1)
	const blockedFor = 300 * time.Millisecond // the call must still wait after this
	const bound = 10 * time.Second            // the call must return within this after the release

	for name, call := range map[string]func() error{
		"SetMode":     func() error { return adminmode.SetMode(ctx, admin, true, true) },
		"OpenSession": func() error { return slithub_adminmode_model.OpenSession(ctx, admin.ID, 7001, time.Now()) },
	} {
		locked, release, held := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		go func() {
			held <- db.WithTx(ctx, func(ctx context.Context) error {
				if err := slithub_adminmode_model.LockUser(ctx, admin.ID); err != nil {
					close(locked)
					return err
				}
				close(locked)
				<-release
				return nil
			})
		}()
		<-locked
		done := make(chan error, 1)
		go func() { done <- call() }()
		select {
		case err := <-done:
			close(release)
			t.Fatalf("%s returned while the user row was locked: %v", name, err)
		case <-time.After(blockedFor):
		}
		close(release)
		select {
		case err := <-held:
			require.NoError(t, err, name)
		case <-time.After(bound):
			t.Fatalf("%s: the holding transaction did not end", name)
		}
		select {
		case err := <-done:
			require.NoError(t, err, name)
		case <-time.After(bound):
			t.Fatalf("%s did not return after the lock was released", name)
		}
	}
}
