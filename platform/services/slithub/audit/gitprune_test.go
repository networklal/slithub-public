// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPruneGitEvents(t *testing.T) {
	prepare(t)
	gitFetch, ok := audit_model.Action("git_fetch"), true
	if _, ok = audit_model.MessageTemplate(gitFetch); !ok {
		gitFetch = audit_model.Define("git_fetch", "Fetched.") // services/slithub/gitevent is not imported here
	}
	require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error {
		return RecordTx(ctx, nil, gitFetch, repoScope, nil, nil)
	}))
	record(t, t.Context(), nil)
	_, err := db.GetEngine(t.Context()).Exec("UPDATE audit_event SET timestamp_unix = ? WHERE action = ?", time.Now().Add(-8*24*time.Hour).Unix(), string(gitFetch))
	require.NoError(t, err)

	cron := &user_model.User{ID: -1, Name: "(Cron)"}
	require.NoError(t, Prune(t.Context(), cron, 0)) // runs although the general prune is off
	assert.EqualValues(t, 1, count(t, new(slithub_audit_model.Drop)))
	evs, _, err := audit_model.FindEvents(t.Context(), &audit_model.EventSearchOptions{})
	require.NoError(t, err)
	actions := map[audit_model.Action]bool{}
	for _, e := range evs {
		actions[e.Action] = true
	}
	assert.False(t, actions[gitFetch], "the old Git event is deleted")
	assert.True(t, actions[audit_model.RepositoryCreate], "other events are kept")
	assert.True(t, actions[ActionAuditEventsPrune], "audit_events_prune is recorded")
	r, err := slithub_audit_model.Verify(t.Context())
	require.NoError(t, err)
	assert.True(t, r.OK, "a dropped Git event is no chain break: %+v", r.FirstBroken)
}

// gitFetchAction defines git_fetch when services/slithub/gitevent is not imported.
func gitFetchAction() audit_model.Action {
	a := audit_model.Action("git_fetch")
	if _, ok := audit_model.MessageTemplate(a); !ok {
		a = audit_model.Define("git_fetch", "Fetched.")
	}
	return a
}

// recordOldGitEvents records n git_fetch events aged past audit.git_retention_days.
func recordOldGitEvents(t *testing.T, n int) {
	a := gitFetchAction()
	for range n {
		require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error {
			return RecordTx(ctx, nil, a, repoScope, nil, nil)
		}))
	}
	_, err := db.GetEngine(t.Context()).Exec("UPDATE audit_event SET timestamp_unix = ? WHERE action = ?", time.Now().Add(-8*24*time.Hour).Unix(), string(a))
	require.NoError(t, err)
	_, err = db.GetEngine(t.Context()).Where("1=1").Delete(new(slithub_audit_model.Drop))
	require.NoError(t, err)
}

// TestPruneGitEventsBatches (X15-27 (a)): more expired Git events than one batch are all dropped, one
// audit_events_prune per batch, and the chain still verifies.
func TestPruneGitEventsBatches(t *testing.T) {
	prepare(t)
	defer test.MockVariableValue(&gitPruneBatch, 2)()
	recordOldGitEvents(t, 5)
	record(t, t.Context(), nil)

	require.NoError(t, Prune(t.Context(), &user_model.User{ID: -1, Name: "(Cron)"}, 0))
	assert.EqualValues(t, 5, count(t, new(slithub_audit_model.Drop)))
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(gitFetchAction())).Count(new(audit_model.Event))
	require.NoError(t, err)
	assert.Zero(t, n)
	var prunes []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(ActionAuditEventsPrune)).Find(&prunes))
	assert.Len(t, prunes, 3)
	sum := 0.0
	for _, e := range prunes {
		var md struct {
			After map[string]any `json:"after"`
		}
		require.NoError(t, json.Unmarshal([]byte(e.Metadata), &md))
		c, _ := md.After["git_pruned_count"].(float64)
		sum += c
	}
	assert.EqualValues(t, 5, sum)
	t.Run("BR-GOV-02-009 #7 a Git event older than audit.git_retention_days is pruned and the chain still verifies", func(t *testing.T) {
		r, err := slithub_audit_model.Verify(t.Context())
		require.NoError(t, err)
		assert.True(t, r.OK, "%+v", r.FirstBroken)
	})
}
