// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// prepare gives a clean database with three chained events stamped 1000, 2000 and 3000; it returns their IDs.
func prepare(t *testing.T) []int64 {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, bean := range []any{new(audit_model.Event), new(ChainRow), new(ChainHead), new(Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &ChainHead{ID: 1})) // migration 2 creates head row 1
	ids := make([]int64, 3)
	for i := range ids {
		e := &audit_model.Event{Action: audit_model.UserCreate, ActorID: 1, ActorName: "user1", ScopeType: audit_model.ScopeUser, ScopeID: 1,
			Origin: audit_model.OriginAPI, Metadata: `{"k":1}`, TimestampUnix: timeutil.TimeStamp(1000 * (i + 1))}
		require.NoError(t, InsertChained(t.Context(), e))
		ids[i] = e.ID
	}
	return ids
}

func verify(t *testing.T) *Report {
	r, err := Verify(t.Context())
	require.NoError(t, err)
	return r
}

func exec(t *testing.T, sql string, args ...any) {
	_, err := db.GetEngine(t.Context()).Exec(append([]any{sql}, args...)...)
	require.NoError(t, err)
}

func TestVerifyOK(t *testing.T) {
	prepare(t)
	r := verify(t)
	assert.True(t, r.OK)
	assert.Nil(t, r.FirstBroken)
	assert.EqualValues(t, 3, r.Checked)
	assert.EqualValues(t, 1, r.FirstSeq)
	assert.EqualValues(t, 3, r.LastSeq)
}

func TestVerifyBreaks(t *testing.T) {
	cases := []struct {
		name   string
		breaks func(ids []int64)
		seq    int64
		reason string
	}{
		{"changed event", func(ids []int64) { exec(t, "UPDATE audit_event SET message='x' WHERE id=?", ids[1]) }, 2, "hash_mismatch"},
		{"deleted chain row", func([]int64) { exec(t, "DELETE FROM slithub_audit_chain WHERE seq=2") }, 3, "seq_gap"},
		{"deleted event", func(ids []int64) { exec(t, "DELETE FROM audit_event WHERE id=?", ids[1]) }, 2, "event_missing"},
		{"deleted tail", func([]int64) { exec(t, "DELETE FROM slithub_audit_chain WHERE seq=3") }, 3, "head_mismatch"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.breaks(prepare(t))
			r := verify(t)
			assert.False(t, r.OK)
			require.NotNil(t, r.FirstBroken)
			assert.Equal(t, c.reason, r.FirstBroken.Reason)
			assert.Equal(t, c.seq, r.FirstBroken.Seq)
		})
	}
}

func TestPruneBefore(t *testing.T) {
	ids := prepare(t)
	a, err := PruneBefore(t.Context(), 2500)
	require.NoError(t, err)
	require.NotNil(t, a)
	assert.EqualValues(t, 2, a.Seq)
	assert.Equal(t, ids[1], a.EventID)
	assert.EqualValues(t, 2, a.PrunedCount)
	r := verify(t)
	assert.True(t, r.OK)
	assert.EqualValues(t, 1, r.Checked)
	require.NotNil(t, r.Anchor)

	a, err = PruneBefore(t.Context(), 500)
	require.NoError(t, err)
	assert.Nil(t, a)
}

func TestUnchainedEvent(t *testing.T) {
	prepare(t)
	require.NoError(t, db.Insert(t.Context(), &audit_model.Event{Action: audit_model.UserCreate, ScopeType: audit_model.ScopeUser, TimestampUnix: 1}))
	r := verify(t)
	assert.EqualValues(t, 1, r.UnchainedEvents)
	assert.False(t, r.OK)
}

func TestSearchOptionsRange(t *testing.T) {
	prepare(t)
	evs, n, err := db.FindAndCount[audit_model.Event](t.Context(), &SearchOptions{Since: 1500, Until: 3000})
	require.NoError(t, err)
	assert.EqualValues(t, 2, n)
	assert.Len(t, evs, 2)
}

// The ip_address entry is keyed by SECRET_KEY, so a reader who sees the link hash cannot brute-force the IP.
func TestIPEntryKeyed(t *testing.T) {
	defer test.MockVariableValue(&setting.SecretKey, "k1")()
	a := IPEntry("192.0.2.1")
	raw := sha256.Sum256([]byte("192.0.2.1"))
	assert.NotEqual(t, hex.EncodeToString(raw[:]), a)
	assert.NotEqual(t, a, IPEntry("192.0.2.2"))
	setting.SecretKey = "k2"
	assert.NotEqual(t, a, IPEntry("192.0.2.1"))
}

func TestHeadSeq(t *testing.T) {
	prepare(t)
	seq, err := HeadSeq(t.Context())
	require.NoError(t, err)
	assert.EqualValues(t, 3, seq)
}

func TestChainRowsAfter(t *testing.T) {
	ids := prepare(t)
	rows, err := ChainRowsAfter(t.Context(), 1, 1)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.EqualValues(t, 2, rows[0].Seq)
	assert.Equal(t, ids[1], rows[0].EventID)
	rows, err = ChainRowsAfter(t.Context(), 1, 10)
	require.NoError(t, err)
	assert.Len(t, rows, 2)
	rows, err = ChainRowsAfter(t.Context(), 3, 10)
	require.NoError(t, err)
	assert.Empty(t, rows)
}

// TestVerifyDropRowMustMatch (X15-27 (c)): a missing event passes only for a Git drop row of the same seq.
func TestVerifyDropRowMustMatch(t *testing.T) {
	cases := []struct {
		name   string
		drop   Drop
		reason string
	}{
		{"non-Git drop row", Drop{Seq: 2, Action: "issue:create"}, "event_missing"},
		{"Git drop row of a wrong seq", Drop{Seq: 3, Action: "git_push"}, "event_missing"},
		{"matching Git drop row", Drop{Seq: 2, Action: "git_push"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ids := prepare(t)
			_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(Drop))
			require.NoError(t, err)
			exec(t, "DELETE FROM audit_event WHERE id=?", ids[1])
			d := c.drop
			d.EventID, d.DroppedUnix = ids[1], 1
			require.NoError(t, InsertDrops(t.Context(), []*Drop{&d}))
			r := verify(t)
			if c.reason == "" {
				assert.True(t, r.OK, "%+v", r.FirstBroken)
				return
			}
			assert.False(t, r.OK)
			require.NotNil(t, r.FirstBroken)
			assert.Equal(t, c.reason, r.FirstBroken.Reason)
			assert.EqualValues(t, 2, r.FirstBroken.Seq)
		})
	}
}
