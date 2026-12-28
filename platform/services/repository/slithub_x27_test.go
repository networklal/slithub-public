// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository

import (
	"context"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"
	slithub_audit "gitea.dev/services/slithub/audit"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepositoryAuditValues(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	all := func(action audit_model.Action) (res []map[string]any) {
		var es []*audit_model.Event
		require.NoError(t, db.GetEngine(ctx).Where("action = ?", string(action)).Asc("id").Find(&es))
		for _, e := range es {
			res = append(res, audit_model.DecodeMetadata(e.Metadata))
		}
		return res
	}
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})

	require.NoError(t, AddOrUpdateCollaborator(ctx, repo, user, perm.AccessModeWrite))
	require.NoError(t, AddOrUpdateCollaborator(ctx, repo, user, perm.AccessModeAdmin))
	require.NoError(t, AddOrUpdateCollaborator(ctx, repo, user, perm.AccessModeAdmin))
	require.NoError(t, DeleteCollaboration(ctx, repo, user))
	require.Len(t, all(audit_model.RepositoryCollaboratorAdd), 1)
	require.Len(t, all(audit_model.RepositoryCollaboratorAccess), 1)
	assert.Equal(t, "write", all(audit_model.RepositoryCollaboratorAccess)[0]["before"].(map[string]any)["access_mode"])
	require.Len(t, all(audit_model.RepositoryCollaboratorRemove), 1)

	wiki := repo_model.RepoUnit{RepoID: repo.ID, Type: unit.TypeWiki, Config: new(repo_model.UnitConfig)}
	require.NoError(t, UpdateRepositoryUnits(ctx, repo, nil, []unit.Type{unit.TypeWiki}))
	require.NoError(t, UpdateRepositoryUnits(ctx, repo, []repo_model.RepoUnit{wiki}, nil))
	units := all(slithub_audit.ActionRepoUnitUpdate)
	require.Len(t, units, 2)
	assert.Equal(t, true, units[0]["before"].(map[string]any)["wiki"])
	assert.Equal(t, true, units[1]["after"].(map[string]any)["wiki"])
	// the part a migration calls writes no event
	wiki.ID = 0
	require.NoError(t, db.WithTx(ctx, func(ctx context.Context) error {
		return updateRepositoryUnits(ctx, repo, []repo_model.RepoUnit{wiki}, []unit.Type{unit.TypeReleases})
	}))
	assert.Len(t, all(slithub_audit.ActionRepoUnitUpdate), 2)

	// a fork that is made private with its source has its own event
	source := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 10})
	source.LoadOwner(ctx) //nolint:errcheck // MakeRepoPrivate loads it again
	source.Owner.Visibility = structs.VisibleTypePublic
	require.NoError(t, MakeRepoPrivate(ctx, source, true))
	forks, err := repo_model.GetRepositoriesByForkID(ctx, source.ID)
	require.NoError(t, err)
	events := all(audit_model.RepositoryVisibility)
	assert.Len(t, events, 1+len(forks))
	assert.Equal(t, "public", events[0]["before"])
	assert.Equal(t, "private", events[0]["after"])
	require.NoError(t, MakeRepoPrivate(ctx, source, true))
	assert.Len(t, all(audit_model.RepositoryVisibility), 1+len(forks))
}
