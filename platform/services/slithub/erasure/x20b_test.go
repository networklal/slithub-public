// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package erasure

import (
	"context"
	"errors"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	erasure_model "gitea.dev/models/slithub/erasure"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm/contexts"
)

// failMemberRewrite fails the rewrite of the member event while on: the redaction stops after its first batch.
type failMemberRewrite struct{ on bool }

func (h *failMemberRewrite) BeforeProcess(c *contexts.ContextHook) (context.Context, error) {
	if h.on && strings.HasPrefix(c.SQL, "UPDATE") && strings.Contains(c.SQL, "audit_event") {
		for _, a := range c.Args {
			if s, ok := a.(string); ok && strings.Contains(s, `"member":`) {
				return c.Ctx, errors.New("injected")
			}
		}
	}
	return c.Ctx, nil
}

func (*failMemberRewrite) AfterProcess(*contexts.ContextHook) error { return nil }

// X20b 23: names that the first batches of a failed erasure replaced are still removed by the next request, also
// when recovery ended the first one.
func TestEraseSubmittedAgainKeepsNames(t *testing.T) {
	const login, fullName, email = "x20bjdoe", "Zed Fullname", "x20bjdoe@example.com"
	hook := &failMemberRewrite{}
	for _, interrupted := range []bool{false, true} {
		admin := prepare(t)
		if !interrupted {
			unittest.GetXORMEngine().AddHook(hook)
		}
		ctx := t.Context()
		registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyErasureRedactBatchSize, Value: int64(10)}})
		u := newUser(t, login)
		u.FullName = fullName
		require.NoError(t, user_model.UpdateUserCols(ctx, u, "full_name"))
		add := func(e *audit_model.Event) {
			e.Origin, e.TimestampUnix = audit_model.OriginAPI, 1000
			require.NoError(t, slithub_audit_model.InsertChained(ctx, e))
		}
		add(&audit_model.Event{Action: "user:update", ActorID: u.ID, ActorName: login, ScopeType: audit_model.ScopeUser, ScopeID: u.ID, ScopeName: login,
			Metadata: `{"email":"` + email + `","previous_full_name":"` + fullName + `"}`})
		r, err := Submit(ctx, admin, SubmitOptions{Kind: erasure_model.KindErase, UserID: u.ID})
		require.NoError(t, err)
		for range 10 {
			add(&audit_model.Event{Action: audit_model.UserCreate, ActorID: admin.ID, ActorName: admin.Name, ScopeType: audit_model.ScopeSystem})
		}
		add(&audit_model.Event{Action: "organization:team:member:remove", ActorID: admin.ID, ActorName: admin.Name, ScopeType: audit_model.ScopeOrganization,
			ScopeID: 3, ScopeName: "org3", Metadata: `{"member":"` + login + `"}`})

		// the account is deleted without a user:delete event, which would hold the login again
		stored := ""
		deleted := deleteUser
		restore := test.MockVariableValue(&deleteUser, func(ctx context.Context, u *user_model.User, purge bool) error {
			row, err := erasure_model.GetByID(ctx, r.ID)
			if err != nil {
				return err
			}
			stored = row.Names
			defer test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDisabled)()
			return deleted(ctx, u, purge)
		})
		hook.on = true
		require.NoError(t, RunDue(ctx, admin))
		hook.on = false
		restore()
		for _, v := range []string{login + `"`, fullName, email} {
			assert.Contains(t, stored, v, "on the request row before the account is deleted")
		}
		first := lastRequest(t)
		require.Equal(t, erasure_model.StateFailed, first.State, first.Failure)
		require.Contains(t, first.Failure, "injected")
		_, err = user_model.GetUserByID(ctx, u.ID)
		require.True(t, user_model.IsErrUserNotExist(err))
		if interrupted { // as the process had stopped instead: recovery ends the request
			_, err := db.GetEngine(ctx).Exec("UPDATE slithub_erasure SET state = ?, started_unix = 1 WHERE id = ?", erasure_model.StateRunning, r.ID)
			require.NoError(t, err)
			startedAt(t, 100)
			require.NoError(t, RunDue(ctx, admin))
			require.Equal(t, erasure_model.StateFailed, lastRequest(t).State)
		}

		second, err := Submit(ctx, admin, SubmitOptions{Kind: erasure_model.KindErase, UserID: u.ID})
		require.NoError(t, err)
		require.NoError(t, RunDue(ctx, admin))
		require.Equal(t, erasure_model.StateDone, lastRequest(t).State, lastRequest(t).Failure)

		var events []*audit_model.Event
		require.NoError(t, db.GetEngine(ctx).Find(&events))
		for _, e := range events {
			text := strings.ToLower(e.ActorName + " " + e.ScopeName + " " + e.Message + " " + e.Metadata)
			for _, v := range []string{login, fullName, email} {
				assert.NotContains(t, text, strings.ToLower(v), "event %d %s", e.ID, e.Action)
			}
		}
		for _, id := range []int64{r.ID, second.ID} {
			row, err := erasure_model.GetByID(ctx, id)
			require.NoError(t, err)
			assert.Empty(t, row.Names, "request %d", id)
		}
	}
}

// X20b 23: a cancelled request's stored names count too. The account went by an ordinary delete, and the e-mail is
// held only by an event that the first batch of the failed erasure rewrites.
func TestEraseAfterCancelledKeepsNames(t *testing.T) {
	const login, fullName, email = "x20bcancel", "Yan Cancelname", "x20bcancel@elsewhere.example.com"
	hook := &failMemberRewrite{}
	admin := prepare(t)
	unittest.GetXORMEngine().AddHook(hook)
	ctx := t.Context()
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyErasureRedactBatchSize, Value: int64(10)}})
	u := newUser(t, login)
	u.FullName = fullName
	require.NoError(t, user_model.UpdateUserCols(ctx, u, "full_name"))
	add := func(e *audit_model.Event) {
		e.Origin, e.TimestampUnix = audit_model.OriginAPI, 1000
		require.NoError(t, slithub_audit_model.InsertChained(ctx, e))
	}
	add(&audit_model.Event{Action: "user:email:add", ActorID: u.ID, ActorName: login, ScopeType: audit_model.ScopeUser, ScopeID: u.ID, ScopeName: login,
		Metadata: `{"email":"` + email + `","previous_full_name":"` + fullName + `"}`})
	for range 10 {
		add(&audit_model.Event{Action: audit_model.UserCreate, ActorID: admin.ID, ActorName: admin.Name, ScopeType: audit_model.ScopeSystem})
	}
	add(&audit_model.Event{Action: "organization:team:member:remove", ActorID: admin.ID, ActorName: admin.Name, ScopeType: audit_model.ScopeOrganization,
		ScopeID: 3, ScopeName: "org3", Metadata: `{"member":"` + email + `"}`})
	add(&audit_model.Event{Action: "organization:team:member:remove", ActorID: admin.ID, ActorName: admin.Name, ScopeType: audit_model.ScopeOrganization,
		ScopeID: 3, ScopeName: "org3", Metadata: `{"member":"` + login + `"}`})
	require.NoError(t, SubmitDelete(ctx, admin, u, false))

	first, err := Submit(ctx, admin, SubmitOptions{Kind: erasure_model.KindErase, UserID: u.ID})
	require.NoError(t, err)
	hook.on = true
	require.NoError(t, RunDue(ctx, admin))
	hook.on = false
	require.Equal(t, erasure_model.StateFailed, lastRequest(t).State, lastRequest(t).Failure)
	_, err = Cancel(ctx, admin, first.ID)
	require.NoError(t, err)

	second, err := Submit(ctx, admin, SubmitOptions{Kind: erasure_model.KindErase, UserID: u.ID})
	require.NoError(t, err)
	require.NoError(t, RunDue(ctx, admin))
	require.Equal(t, erasure_model.StateDone, lastRequest(t).State, lastRequest(t).Failure)

	var events []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Find(&events))
	for _, e := range events {
		text := strings.ToLower(e.ActorName + " " + e.ScopeName + " " + e.Message + " " + e.Metadata)
		for _, v := range []string{login, fullName, email} {
			assert.NotContains(t, text, strings.ToLower(v), "event %d %s", e.ID, e.Action)
		}
	}
	for _, id := range []int64{first.ID, second.ID} {
		row, err := erasure_model.GetByID(ctx, id)
		require.NoError(t, err)
		assert.Empty(t, row.Names, "request %d", id)
	}
}
