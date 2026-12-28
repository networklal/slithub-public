// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package housekeeping

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// prepare replaces the run by one that blocks until release is closed.
func prepare(t *testing.T) (doer *user_model.User, repo *repo_model.Repository, release chan struct{}, started, done *atomic.Int32) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))

	release, started, done = make(chan struct{}), new(atomic.Int32), new(atomic.Int32)
	gate := release
	t.Cleanup(test.MockVariableValue(&setting.Git.Timeout.GC, 60))
	t.Cleanup(test.MockVariableValue(&run, func(ctx context.Context, _ *repo_model.Repository, _ time.Duration) {
		_, bounded := ctx.Deadline() // GitGcRepo ignores its timeout argument (A-379 item 8)
		assert.True(t, bounded)
		started.Add(1)
		<-gate
		done.Add(1)
	}))
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}),
		unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}),
		release, started, done
}

func idle(repoID int64) func() bool {
	return func() bool {
		_, busy := running.Load(repoID)
		return !busy
	}
}

func TestHousekeepingInBackground(t *testing.T) {
	doer, repo, release, started, done := prepare(t)

	require.NoError(t, Start(t.Context(), doer, repo)) // returns while the run is still blocked
	require.Eventually(t, func() bool { return started.Load() == 1 }, 5*time.Second, 10*time.Millisecond)
	assert.EqualValues(t, 0, done.Load())

	close(release)
	require.Eventually(t, idle(repo.ID), 5*time.Second, 10*time.Millisecond)
	assert.EqualValues(t, 1, done.Load())
}

func TestHousekeepingOneAtATime(t *testing.T) {
	doer, repo, release, started, done := prepare(t)

	require.NoError(t, Start(t.Context(), doer, repo))
	require.Eventually(t, func() bool { return started.Load() == 1 }, 5*time.Second, 10*time.Millisecond)
	require.NoError(t, Start(t.Context(), doer, repo))

	close(release)
	require.Eventually(t, idle(repo.ID), 5*time.Second, 10*time.Millisecond)
	require.Never(t, func() bool { return started.Load() > 1 }, 300*time.Millisecond, 10*time.Millisecond)

	require.NoError(t, Start(t.Context(), doer, repo)) // the ended run left no entry behind
	require.Eventually(t, func() bool { return done.Load() == 2 }, 5*time.Second, 10*time.Millisecond)
	require.Eventually(t, idle(repo.ID), 5*time.Second, 10*time.Millisecond)
}

func TestHousekeepingAudited(t *testing.T) {
	doer, repo, release, _, _ := prepare(t)
	close(release)
	events := func() []*audit_model.Event {
		var res []*audit_model.Event
		require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(ActionRepoHousekeeping)).Find(&res))
		return res
	}

	require.NoError(t, Start(t.Context(), doer, repo))
	require.Len(t, events(), 1)
	e := events()[0]
	assert.Equal(t, doer.ID, e.ActorID)
	assert.Equal(t, audit_model.ScopeRepository, e.ScopeType)
	assert.Equal(t, repo.ID, e.ScopeID)

	require.NoError(t, Start(t.Context(), doer, repo)) // one event per accepted call
	assert.Len(t, events(), 2)
	require.Eventually(t, idle(repo.ID), 5*time.Second, 10*time.Millisecond)
}

func TestHousekeepingWaitsForSlot(t *testing.T) {
	doer, repo, release, started, done := prepare(t)
	other := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})

	require.NoError(t, Start(t.Context(), doer, repo))
	require.Eventually(t, func() bool { return started.Load() == 1 }, 5*time.Second, 10*time.Millisecond)
	require.NoError(t, Start(t.Context(), doer, other))
	require.Never(t, func() bool { return started.Load() > 1 }, 300*time.Millisecond, 10*time.Millisecond)

	close(release)
	require.Eventually(t, func() bool { return done.Load() == 2 }, 5*time.Second, 10*time.Millisecond)
	require.Eventually(t, idle(repo.ID), 5*time.Second, 10*time.Millisecond)
	require.Eventually(t, idle(other.ID), 5*time.Second, 10*time.Millisecond)
}

func TestHousekeepingRefused(t *testing.T) {
	_, _, _, started, _ := prepare(t)
	writer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4})
	perm, err := access_model.GetDoerRepoPermission(t.Context(), repo, writer)
	require.NoError(t, err)
	require.True(t, perm.CanWrite(unit.TypeCode))
	require.False(t, perm.IsAdmin())

	for _, doer := range []*user_model.User{writer, nil} {
		require.ErrorIs(t, Start(t.Context(), doer, repo), util.ErrPermissionDenied)
	}
	_, busy := running.Load(repo.ID)
	assert.False(t, busy)
	assert.EqualValues(t, 0, started.Load())
	unittest.AssertNotExistsBean(t, &audit_model.Event{Action: ActionRepoHousekeeping})
}

func TestHousekeepingNeedsAuditRecord(t *testing.T) {
	doer, repo, _, started, _ := prepare(t)
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(slithub_audit_model.ChainHead)) // the record cannot be chained
	require.NoError(t, err)

	require.Error(t, Start(t.Context(), doer, repo))
	_, busy := running.Load(repo.ID)
	assert.False(t, busy)
	assert.EqualValues(t, 0, started.Load())
}
