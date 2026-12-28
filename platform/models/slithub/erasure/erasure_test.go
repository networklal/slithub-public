// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package erasure

import (
	"context"
	"errors"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEmailEntry(t *testing.T) {
	e := EmailEntry("A@Example.com")
	assert.Len(t, e, 64)
	assert.Equal(t, e, EmailEntry("a@example.com"))
	assert.NotEqual(t, e, EmailEntry("b@example.com"))
}

func TestRecordErasedEmails(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(ErasedEmail))
	require.NoError(t, err)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	n, err := RecordErasedEmails(t.Context(), u)
	require.NoError(t, err)
	assert.Positive(t, n)
	_, err = RecordErasedEmails(t.Context(), u)
	require.NoError(t, err)
	cnt, err := db.GetEngine(t.Context()).Count(new(ErasedEmail))
	require.NoError(t, err)
	assert.EqualValues(t, n, cnt) // the second run inserts nothing
	assert.True(t, IsErasedEmail(t.Context(), u.GetPlaceholderEmail()))
	assert.False(t, IsErasedEmail(t.Context(), "nobody@example.com"))
}

func TestCommitUserByEmail(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ghost := &user_model.User{ID: 999, Name: "gone", LowerName: "gone"}
	require.NoError(t, db.Insert(t.Context(), &ErasedEmail{EmailEntry: EmailEntry("gone@example.com")}))
	require.NoError(t, db.Insert(t.Context(), &ErasedEmail{EmailEntry: EmailEntry(ghost.GetPlaceholderEmail())}))
	legacy := "user2@" + setting.Service.NoReplyAddress
	require.NoError(t, db.Insert(t.Context(), &ErasedEmail{EmailEntry: EmailEntry(legacy)}))

	u, err := CommitUserByEmail(t.Context(), "gone@example.com")
	require.NoError(t, err)
	assert.Equal(t, user_model.GhostUserID, u.ID)
	u, err = CommitUserByEmail(t.Context(), ghost.GetPlaceholderEmail())
	require.NoError(t, err)
	assert.Equal(t, user_model.GhostUserID, u.ID)
	// a legacy no-reply address whose login a live account holds stays with the ghost user
	u, err = CommitUserByEmail(t.Context(), legacy)
	require.NoError(t, err)
	assert.Equal(t, user_model.GhostUserID, u.ID)
	_, err = CommitUserByEmail(t.Context(), "unknown@example.com")
	assert.True(t, user_model.IsErrUserNotExist(err))

	m, err := CommitUsersByEmails(t.Context(), []string{"Gone@example.com", "user2@example.com", "unknown@example.com"})
	require.NoError(t, err)
	assert.Equal(t, user_model.GhostUserID, m.GetByEmail("gone@example.com").ID)
	assert.EqualValues(t, 2, m.GetByEmail("user2@example.com").ID)
	assert.Nil(t, m.GetByEmail("unknown@example.com"))
}

func TestCleaner(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	called := int64(0)
	RegisterCleaner("test", func(_ context.Context, id int64) (int64, error) {
		called = id
		if id == 13 {
			return 0, errors.New("boom")
		}
		return 1, nil
	})
	out, err := RunCleaners(t.Context(), 12)
	require.NoError(t, err)
	assert.EqualValues(t, 1, out["test"])
	assert.EqualValues(t, 12, called)
	_, err = RunCleaners(t.Context(), 13)
	assert.ErrorContains(t, err, "cleaner test")
	assert.Contains(t, CleanerNames(), "test")
}

// emptyRequests clears the request and hold tables, which the fixtures do not cover.
func emptyRequests(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, bean := range []any{new(Request), new(PurgeHold)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
}

// TestCommittedCond (X17f section 2): who is committed to deletion, per request state, owner of the block and block.
func TestCommittedCond(t *testing.T) {
	emptyRequests(t)
	ctx := t.Context()
	committed := func() []int64 {
		var ids []int64
		require.NoError(t, db.GetEngine(ctx).Table("user").Cols("id").Where(CommittedCond()).Asc("id").Find(&ids))
		return ids
	}
	noRequest := func() {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(new(Request))
		require.NoError(t, err)
	}
	whenBlocked := map[string]bool{ // no other ended request commits anybody
		StateFailed + "/" + HoldHeld: true, StateFailed + "/" + HoldUnknown: true, StateCancelled + "/" + HoldUnknown: true,
	}
	for _, state := range []string{StatePending, StateRunning, StateFailed, StateCancelled, StateDone} {
		for _, hold := range []string{HoldUnknown, HoldHeld, HoldIndependent, HoldEnded} {
			for _, blocked := range []bool{false, true} {
				noRequest()
				require.NoError(t, user_model.UpdateUserCols(ctx, &user_model.User{ID: 2, ProhibitLogin: blocked}, "prohibit_login"))
				require.NoError(t, Insert(ctx, &Request{Kind: KindDelete, SubjectType: SubjectUser, UserID: 2, State: state, LoginHold: hold}))
				var want []int64
				if state == StatePending || state == StateRunning || blocked && whenBlocked[state+"/"+hold] {
					want = []int64{2}
				}
				assert.ElementsMatch(t, want, committed(), "state %s, hold %q, blocked %v", state, hold, blocked)
			}
		}
	}

	noRequest()
	require.NoError(t, Insert(ctx, &Request{Kind: KindErase, SubjectType: SubjectImported, UserID: 2, State: StatePending}))
	assert.Empty(t, committed(), "an imported subject is no account")

	require.NoError(t, HoldPurge(WithRequest(ctx, 77), 2))
	require.NoError(t, HoldPurge(ctx, 2))
	require.NoError(t, HoldPurge(ctx, 4))
	assert.Equal(t, []int64{2, 4}, committed(), "a purge hold alone")
	var holds []*PurgeHold
	require.NoError(t, db.GetEngine(ctx).Where("user_id = ?", 2).Asc("id").Find(&holds))
	require.Len(t, holds, 2)
	assert.EqualValues(t, 77, holds[0].ErasureID)
	assert.Zero(t, holds[1].ErasureID)
	n, err := DeletePurgeHolds(ctx, 2)
	require.NoError(t, err)
	assert.EqualValues(t, 2, n)
	assert.Equal(t, []int64{4}, committed(), "the holds of another account stay")
	emptyRequests(t)
}

// TestMoveState (X17f 4.5): the state changes only from the expected value.
func TestMoveState(t *testing.T) {
	emptyRequests(t)
	ctx := t.Context()
	r := &Request{Kind: KindDelete, SubjectType: SubjectUser, UserID: 2, State: StatePending}
	require.NoError(t, Insert(ctx, r))
	state := func() string {
		got, err := GetByID(ctx, r.ID)
		require.NoError(t, err)
		return got.State
	}
	ok, err := MoveState(ctx, r.ID, StateFailed, StateCancelled)
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Equal(t, StatePending, state())
	ok, err = MoveState(ctx, r.ID, StatePending, StateCancelled)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, StateCancelled, state())
	ok, err = Claim(ctx, r)
	require.NoError(t, err)
	assert.False(t, ok, "a cancelled request is never claimed")
	ok, err = MoveState(ctx, r.ID+1, StatePending, StateCancelled)
	require.NoError(t, err)
	assert.False(t, ok)
}

// TestParseReport (X17f 4.5): a decode error is returned; the display form stays usable.
func TestParseReport(t *testing.T) {
	r := &Request{}
	rep, err := r.ParseReport()
	require.NoError(t, err)
	assert.Empty(t, rep.Irreversible)
	r.SetReport(&Report{Irreversible: []Step{{Step: "issues_deleted", Count: 3}}})
	rep, err = r.ParseReport()
	require.NoError(t, err)
	assert.Equal(t, []Step{{Step: "issues_deleted", Count: 3}}, rep.Irreversible)
	r.Report = `{"irreversible":[{"step"`
	rep, err = r.ParseReport()
	require.Error(t, err)
	require.NotNil(t, rep)
	assert.NotNil(t, r.GetReport().Irreversible)
	assert.Empty(t, r.GetReport().Irreversible)
}
