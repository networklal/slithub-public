// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"slices"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	erasure_model "gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedactVerify(t *testing.T) {
	ids := prepare(t)
	exec(t, "DELETE FROM slithub_audit_redaction")
	exec(t, "DELETE FROM slithub_erasure")
	running(t, 7)
	change := func(e *audit_model.Event) bool {
		if e.ID != ids[1] {
			return false
		}
		e.ActorName = "erased-7"
		return true
	}
	_, _, err := Redact(t.Context(), 7, 0, change)
	assert.ErrorIs(t, err, ErrRedactSubject)

	n, digest, err := Redact(t.Context(), 7, 1, change)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	assert.Len(t, digest, 64)
	r := verify(t)
	assert.True(t, r.OK, "%+v", r.FirstBroken)
	assert.EqualValues(t, 1, r.Redacted)

	// the request's final event holds the last link
	end := &audit_model.Event{Action: "erasure_complete", ActorID: 1, ScopeType: audit_model.ScopeUser, ScopeID: 1, Origin: audit_model.OriginAPI,
		Metadata: `{"after":{"erasure_id":7,"redaction_digest":"` + digest + `"}}`, TimestampUnix: timeutil.TimeStamp(4000)}
	require.NoError(t, InsertChained(t.Context(), end))
	exec(t, "UPDATE slithub_erasure SET end_event_id = ? WHERE id = 7", end.ID)
	assert.True(t, verify(t).OK)

	// an end event naming another request breaks the redaction chain
	exec(t, "UPDATE slithub_erasure SET end_event_id = ? WHERE id = 7", ids[0])
	assert.Equal(t, "redaction_mismatch", verify(t).FirstBroken.Reason)
	exec(t, "UPDATE slithub_erasure SET end_event_id = ? WHERE id = 7", end.ID)

	// changing the redacted event again is a hash mismatch
	exec(t, "UPDATE audit_event SET actor_name = 'x' WHERE id = ?", ids[1])
	assert.Equal(t, "hash_mismatch", verify(t).FirstBroken.Reason)
	exec(t, "UPDATE audit_event SET actor_name = 'erased-7' WHERE id = ?", ids[1])

	// a forged row breaks the link chain
	require.NoError(t, db.Insert(t.Context(), &Redaction{ErasureID: 7, Seq: 2, EventID: ids[2], RedactedHash: "f", PrevLink: "x", Link: "y"}))
	assert.Equal(t, "redaction_mismatch", verify(t).FirstBroken.Reason)
	exec(t, "DELETE FROM slithub_audit_redaction WHERE seq = 2")
	assert.True(t, verify(t).OK)

	// a prune past the redacted event removes its row
	_, err = PruneBefore(t.Context(), timeutil.TimeStamp(2500))
	require.NoError(t, err)
	cnt, err := db.GetEngine(t.Context()).Count(new(Redaction))
	require.NoError(t, err)
	assert.EqualValues(t, 0, cnt)
	assert.True(t, verify(t).OK)
}

func TestRedactBatches(t *testing.T) {
	prepare(t)
	exec(t, "DELETE FROM slithub_audit_redaction")
	exec(t, "DELETE FROM slithub_erasure")
	running(t, 8)
	for i := 0; i < 22; i++ {
		require.NoError(t, InsertChained(t.Context(), &audit_model.Event{Action: audit_model.UserCreate, ActorID: 9, ActorName: "dev", ScopeType: audit_model.ScopeUser, ScopeID: 9, Origin: audit_model.OriginAPI, TimestampUnix: timeutil.TimeStamp(5000 + i)}))
	}
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyErasureRedactBatchSize, Value: int64(10)}})
	t.Cleanup(func() { registry.Replace(nil) })
	seen := 0
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	change := func(e *audit_model.Event) bool {
		if e.ActorID != 9 {
			return false
		}
		seen++
		if seen == 11 {
			cancel()
		}
		e.ActorName = "erased-8"
		return true
	}
	n, digest, err := Redact(ctx, 8, 9, change)
	require.Error(t, err)
	assert.EqualValues(t, 7, n) // the first batch of 10 holds the 3 events of prepare and 7 of the subject
	var rows []*Redaction
	require.NoError(t, db.GetEngine(t.Context()).Where("erasure_id = 8").Asc("seq").Find(&rows))
	require.Len(t, rows, 7)
	assert.Equal(t, rows[6].Link, digest)
	for i := 1; i < len(rows); i++ {
		assert.Equal(t, rows[i-1].Link, rows[i].PrevLink)
	}
	r := verify(t)
	assert.True(t, r.OK, "%+v", r.FirstBroken)
}

// running inserts request id in state running with no end event (the request row Redact runs under).
func running(t *testing.T, id int64) {
	require.NoError(t, db.Insert(t.Context(), &erasure_model.Request{ID: id, Kind: "erase", SubjectType: "user", UserID: id, State: erasure_model.StateRunning}))
}

// redactOne redacts the events evs under request id in one Redact run.
func redactOne(t *testing.T, id int64, evs ...int64) {
	_, _, err := Redact(t.Context(), id, 1, func(e *audit_model.Event) bool {
		if !slices.Contains(evs, e.ID) {
			return false
		}
		e.ActorName = "erased"
		return true
	})
	require.NoError(t, err)
}

func TestVerifyBreaksOnRedactionRowsWithoutRequest(t *testing.T) {
	ids := prepare(t)
	exec(t, "DELETE FROM slithub_audit_redaction")
	exec(t, "DELETE FROM slithub_erasure")
	running(t, 7)
	redactOne(t, 7, ids[1])
	require.True(t, verify(t).OK)
	exec(t, "DELETE FROM slithub_erasure WHERE id = 7")
	r := verify(t)
	require.NotNil(t, r.FirstBroken)
	assert.Equal(t, "redaction_mismatch", r.FirstBroken.Reason)
}

func TestVerifyEndEventZeroOnlyWhileRunning(t *testing.T) {
	ids := prepare(t)
	exec(t, "DELETE FROM slithub_audit_redaction")
	exec(t, "DELETE FROM slithub_erasure")
	running(t, 7)
	redactOne(t, 7, ids[1])
	assert.True(t, verify(t).OK, "running with end_event_id 0")
	for _, state := range []string{erasure_model.StateDone, erasure_model.StateFailed} {
		exec(t, "UPDATE slithub_erasure SET state = ? WHERE id = 7", state)
		r := verify(t)
		require.NotNil(t, r.FirstBroken, state)
		assert.Equal(t, "redaction_mismatch", r.FirstBroken.Reason, state)
	}
}

func TestVerifyBreaksWhenLastRedactionRowDeleted(t *testing.T) {
	ids := prepare(t)
	exec(t, "DELETE FROM slithub_audit_redaction")
	exec(t, "DELETE FROM slithub_erasure")
	running(t, 7)
	redactOne(t, 7, ids[0], ids[1])
	var rows []*Redaction
	require.NoError(t, db.GetEngine(t.Context()).Where("erasure_id = 7").Asc("seq").Find(&rows))
	require.Len(t, rows, 2)
	end := &audit_model.Event{Action: "erasure_complete", ActorID: 1, ScopeType: audit_model.ScopeUser, ScopeID: 1, Origin: audit_model.OriginAPI,
		Metadata: `{"after":{"erasure_id":7,"redaction_digest":"` + rows[1].Link + `"}}`, TimestampUnix: timeutil.TimeStamp(4000)}
	require.NoError(t, InsertChained(t.Context(), end))
	exec(t, "UPDATE slithub_erasure SET end_event_id = ?, state = ? WHERE id = 7", end.ID, erasure_model.StateDone)
	require.True(t, verify(t).OK)
	exec(t, "DELETE FROM slithub_audit_redaction WHERE erasure_id = 7 AND seq = ?", rows[1].Seq)
	r := verify(t)
	assert.False(t, r.OK, "the event no longer matches its chain hash nor a redaction row")
	require.NotNil(t, r.FirstBroken)
	assert.Contains(t, []string{"hash_mismatch", "redaction_mismatch"}, r.FirstBroken.Reason)
}
