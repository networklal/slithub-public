// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	erasure_model "gitea.dev/models/slithub/erasure"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm/contexts"
)

// sqlHook records the statements run while on; a hook cannot be removed, so one is installed and gated.
type sqlHook struct {
	on    bool
	stmts []string
}

func (h *sqlHook) BeforeProcess(c *contexts.ContextHook) (context.Context, error) {
	if h.on && !strings.HasPrefix(c.SQL, "BEGIN") && c.SQL != "COMMIT" {
		h.stmts = append(h.stmts, c.SQL)
	}
	return c.Ctx, nil
}

func (*sqlHook) AfterProcess(*contexts.ContextHook) error { return nil }

var verifyHook = func() func() *sqlHook {
	h := &sqlHook{}
	installed := false
	return func() *sqlHook {
		if !installed {
			unittest.GetXORMEngine().AddHook(h)
			installed = true
		}
		return h
	}
}()

// recordVerify runs Verify and returns its report and statements.
func recordVerify(t *testing.T) (*Report, []string) {
	h := verifyHook()
	h.on, h.stmts = true, nil
	defer func() { h.on = false }()
	r := verify(t)
	return r, h.stmts
}

// X20b 19 and 38 (1): PostgreSQL turns NOT EXISTS into an anti join, never NOT IN.
func TestVerifyCountsUnchainedByAntiJoin(t *testing.T) {
	prepare(t)
	require.NoError(t, db.Insert(t.Context(), &audit_model.Event{Action: audit_model.UserCreate, ActorID: 1, TimestampUnix: 9000}))
	r, stmts := recordVerify(t)
	assert.EqualValues(t, 1, r.UnchainedEvents)
	all := strings.Join(stmts, "\n")
	assert.Contains(t, all, "NOT EXISTS (SELECT 1 FROM slithub_audit_chain")
	assert.NotContains(t, all, "NOT IN (SELECT event_id FROM slithub_audit_chain)")
}

// X20b 38 (2): on PostgreSQL Verify reads one snapshot and never takes the head lock, so audit writes go on.
func TestVerifyPostgresReadsASnapshotWithoutTheHeadLock(t *testing.T) {
	if !setting.Database.Type.IsPostgreSQL() {
		t.Skip("other engines keep the head lock")
	}
	prepare(t)
	_, stmts := recordVerify(t)
	require.NotEmpty(t, stmts)
	assert.Equal(t, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ", stmts[0])
	assert.NotContains(t, strings.Join(stmts, "\n"), "UPDATE slithub_audit_chain_head")

	// the session of a transaction ignores a deadline, so a Verify that waits is caught by a timer
	done := make(chan error, 1)
	require.NoError(t, db.WithTx(t.Context(), func(held context.Context) error {
		if err := lockHead(held); err != nil {
			return err
		}
		go func() {
			_, err := Verify(t.Context())
			done <- err
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(30 * time.Second):
			return errors.New("Verify waits for the head lock")
		}
	}))
}

// X20b 22: the Git retention drop keeps the redaction rows, whose links the erasure event closes.
func TestDropGitEventsKeepsRedactionChain(t *testing.T) {
	prepare(t)
	exec(t, "DELETE FROM slithub_audit_redaction")
	exec(t, "DELETE FROM slithub_audit_drop")
	exec(t, "DELETE FROM slithub_erasure")
	running(t, 7)
	var ids []int64
	for i, action := range []audit_model.Action{audit_model.UserCreate, "git_push", audit_model.UserCreate, "git_fetch"} {
		ts := timeutil.TimeStamp(5000)
		if strings.HasPrefix(string(action), "git_") {
			ts = 10
		}
		e := &audit_model.Event{Action: action, ActorID: 9, ActorName: "dev", ScopeType: audit_model.ScopeUser, ScopeID: 9, Origin: audit_model.OriginAPI, TimestampUnix: ts}
		require.NoError(t, InsertChained(t.Context(), e), i)
		ids = append(ids, e.ID)
	}
	n, digest, err := Redact(t.Context(), 7, 9, func(e *audit_model.Event) bool {
		if e.ActorID != 9 {
			return false
		}
		e.ActorName = "erased-7"
		return true
	})
	require.NoError(t, err)
	require.EqualValues(t, len(ids), n)
	end := &audit_model.Event{Action: "erasure_complete", ActorID: 1, ScopeType: audit_model.ScopeUser, ScopeID: 9, Origin: audit_model.OriginAPI,
		Metadata: `{"after":{"erasure_id":7,"redaction_digest":"` + digest + `"}}`, TimestampUnix: 6000}
	require.NoError(t, InsertChained(t.Context(), end))
	exec(t, "UPDATE slithub_erasure SET end_event_id = ?, state = ? WHERE id = 7", end.ID, erasure_model.StateDone)

	dropped, err := DropEventsBefore(t.Context(), GitDropActions, 100, 10)
	require.NoError(t, err)
	assert.EqualValues(t, 2, dropped)
	r := verify(t)
	assert.True(t, r.OK, "%+v", r.FirstBroken)
}
