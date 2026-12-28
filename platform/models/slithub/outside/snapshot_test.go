// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package outside_test

import (
	"testing"
	"time"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_outside_model "gitea.dev/models/slithub/outside"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtures: user 2 is in teams 1 (Owners) and 2 of organisation 3 and a write collaborator of its repository 3.

func TestSnapshotMember(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_outside_model.SnapshotMember(t.Context(), 3, 2))
	s, err := slithub_outside_model.GetSnapshot(t.Context(), slithub_outside_model.KindMember, 3, 0, 2)
	require.NoError(t, err)
	require.NotNil(t, s)
	d, err := s.Parse()
	require.NoError(t, err)
	assert.Contains(t, d.Teams, int64(1))
	assert.Contains(t, d.Collaborations, slithub_outside_model.Collab{RepoID: 3, Mode: 2})
}

func TestSnapshotCollaborator(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	require.NoError(t, slithub_outside_model.SnapshotCollaborator(t.Context(), repo, 2))
	s, err := slithub_outside_model.GetSnapshot(t.Context(), slithub_outside_model.KindCollaborator, 3, 3, 2)
	require.NoError(t, err)
	require.NotNil(t, s)
	require.NoError(t, slithub_outside_model.SnapshotCollaborator(t.Context(), repo, 12))
	s, err = slithub_outside_model.GetSnapshot(t.Context(), slithub_outside_model.KindCollaborator, 3, 3, 12)
	require.NoError(t, err)
	assert.Nil(t, s, "no collaboration and no role row: nothing is written")
}

func TestSnapshotWindow(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyOutsideSnapshotDays, Value: int64(1)}})
	t.Cleanup(func() { registry.Replace(nil) })
	old := &slithub_outside_model.Snapshot{Kind: slithub_outside_model.KindMember, OrgID: 3, UserID: 4, Reason: "remove", Data: "{}",
		CreatedUnix: time.Now().Add(-48 * time.Hour).Unix()}
	require.NoError(t, db.Insert(t.Context(), old))
	s, err := slithub_outside_model.GetSnapshot(t.Context(), slithub_outside_model.KindMember, 3, 0, 4)
	require.NoError(t, err)
	assert.Nil(t, s, "older than the window is ignored")
	_, n, err := slithub_outside_model.ListSnapshots(t.Context(), slithub_outside_model.KindMember, 3, 0, db.ListOptions{})
	require.NoError(t, err)
	assert.Zero(t, n)
	unittest.AssertNotExistsBean(t, &slithub_outside_model.Snapshot{ID: old.ID})
}
