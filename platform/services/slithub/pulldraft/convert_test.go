// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pulldraft_test

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
	repo_service "gitea.dev/services/repository"
	"gitea.dev/services/slithub/pulldraft"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckConvert(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	require.NoError(t, repo.LoadOwner(ctx))
	user := func(id int64) *user_model.User { return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}) }
	// P posts and only reads, W writes, M is a collaborator with admin, U holds the Maintain role, O owns, S is a site administrator
	p, w, m, u, o, s := user(5), user(4), user(8), user(10), user(2), user(1)
	require.NoError(t, repo_service.AddOrUpdateCollaborator(ctx, repo, w, perm.AccessModeWrite))
	require.NoError(t, repo_service.AddOrUpdateCollaborator(ctx, repo, m, perm.AccessModeAdmin))
	require.NoError(t, db.Insert(ctx, &slithub_role_model.Assignment{
		TargetType: slithub_role_model.ScopeRepo, TargetID: repo.ID,
		PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: u.ID, RoleKey: "maintain",
	}))
	pull := &issues_model.Issue{RepoID: repo.ID, Repo: repo, IsPull: true, PosterID: p.ID}
	plain := &issues_model.Issue{RepoID: repo.ID, Repo: repo, PosterID: p.ID}

	type row struct {
		name     string
		doer     *user_model.User
		issue    *issues_model.Issue
		old, new string
		denied   bool
	}
	rows := []row{
		{"writer to draft", w, pull, "x", "WIP: x", true},
		{"writer to ready", w, pull, "WIP: x", "x", true},
		{"maintain role", u, pull, "x", "WIP: x", true},
		{"writer renames", w, pull, "x", "y", false},
		{"writer changes the prefix form", w, pull, "[WIP] x", "WIP: y", false},
		{"nobody", nil, pull, "x", "WIP: x", true},
		{"plain issue", w, plain, "x", "WIP: x", false},
	}
	for name, doer := range map[string]*user_model.User{"author": p, "admin": m, "owner": o, "site admin": s} {
		rows = append(rows, row{name + " to draft", doer, pull, "x", "WIP: x", false}, row{name + " to ready", doer, pull, "WIP: x", "x", false})
	}
	for _, r := range rows {
		err := pulldraft.CheckConvert(ctx, r.doer, r.issue, r.old, r.new)
		if !r.denied {
			assert.NoError(t, err, r.name)
			continue
		}
		assert.ErrorIs(t, err, util.ErrPermissionDenied, r.name)
		assert.EqualError(t, err, "only the author or a repository administrator can convert a change request to or from draft", r.name)
	}
}
