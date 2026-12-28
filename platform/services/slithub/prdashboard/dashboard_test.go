// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package prdashboard

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion "gitea.dev/models/slithub/repodeletion"
	slithub_role "gitea.dev/models/slithub/role"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func ids(groups []Group) map[string][]int64 {
	out := map[string][]int64{}
	for _, g := range groups {
		out[g.Key] = []int64{}
		for _, i := range g.Items {
			out[g.Key] = append(out[g.Key], i.ID)
		}
	}
	return out
}

func TestWorkflowGroups(t *testing.T) {
	items := issues_model.IssueList{{ID: 1}, {ID: 2}, {ID: 3}, {ID: 4}}
	counts := map[int64][]*issues_model.ReviewCount{
		2: {{Type: issues_model.ReviewTypeReject, Count: 1}, {Type: issues_model.ReviewTypeApprove, Count: 1}},
		3: {{Type: issues_model.ReviewTypeApprove, Count: 2}},
	}
	assert.Equal(t, map[string][]int64{"attention": {1, 2}, "waiting": {4}, "approved": {3}},
		ids(workflowGroups(items, counts, map[int64]bool{1: true})))
}

func TestRoleGroups(t *testing.T) {
	items := issues_model.IssueList{{ID: 1, PosterID: 9}, {ID: 2, PosterID: 8}, {ID: 3, PosterID: 8}}
	got := ids(roleGroups(items, map[int64]bool{1: true, 2: true}, map[int64]bool{1: true, 2: true, 3: true}, 9))
	assert.Equal(t, map[string][]int64{"author": {1}, "reviewer": {2}, "assignee": {3}}, got)
}

func TestView(t *testing.T) {
	for in, want := range map[string]string{"list": "list", "workflow": "workflow", "role": "role", "": "list", "x": "list"} {
		assert.Equal(t, want, View(in), in)
	}
}

func TestShowDraftsDefault(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	show, err := ShowDrafts(t.Context(), 2)
	require.NoError(t, err)
	assert.True(t, show)
	require.NoError(t, SetShowDrafts(t.Context(), 2, false))
	show, err = ShowDrafts(t.Context(), 2)
	require.NoError(t, err)
	assert.False(t, show)
}

// A change request of a repository pending deletion, or of a hidden owner, is in no group.
func TestGroupsLeaveOut(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	pull := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 2}) // open change request of user 1 in repo 1
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: pull.PosterID})
	listed := func(hidden func(int64) bool) bool {
		groups, err := Groups(t.Context(), doer, viewRole, nil, hidden)
		require.NoError(t, err)
		for _, list := range ids(groups) {
			for _, id := range list {
				if id == pull.ID {
					return true
				}
			}
		}
		return false
	}
	assert.True(t, listed(nil), "control")
	assert.False(t, listed(func(ownerID int64) bool { return ownerID == 2 }), "hidden owner")
	// a role that reads no change request lists nothing
	_, err := db.GetEngine(t.Context()).ID(int64(1)).Cols("is_private").Update(&repo_model.Repository{IsPrivate: true})
	require.NoError(t, err)
	_, err = db.GetEngine(t.Context()).ID(pull.ID).Cols("poster_id").Update(&issues_model.Issue{PosterID: 5}) // a stranger to repo 1
	require.NoError(t, err)
	author := doer
	doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	role := func(key string) {
		_, err := slithub_role.SetAssignment(t.Context(), &slithub_role.Assignment{TargetType: slithub_role.ScopeRepo, TargetID: pull.RepoID,
			PrincipalType: slithub_role.PrincipalUser, PrincipalID: doer.ID, RoleKey: key, CreatedBy: 1})
		require.NoError(t, err)
	}
	role(slithub_role.KeyGuest)
	assert.False(t, listed(nil), "guest role")
	role(slithub_role.KeyReporter)
	assert.True(t, listed(nil), "control: reporter role")

	_, err = db.GetEngine(t.Context()).Where("repo_id=? AND type=?", pull.RepoID, unit.TypePullRequests).Delete(new(repo_model.RepoUnit))
	require.NoError(t, err)
	assert.False(t, listed(nil), "pull requests unit switched off")
	require.NoError(t, db.Insert(t.Context(), &repo_model.RepoUnit{RepoID: pull.RepoID, Type: unit.TypePullRequests}))
	assert.True(t, listed(nil), "control: unit on again")
	doer = author
	_, err = db.GetEngine(t.Context()).ID(pull.ID).Cols("poster_id").Update(&issues_model.Issue{PosterID: author.ID})
	require.NoError(t, err)
	_, err = db.GetEngine(t.Context()).ID(int64(1)).Cols("is_private").Update(&repo_model.Repository{IsPrivate: false})
	require.NoError(t, err)
	assert.True(t, listed(nil), "control: public again")

	require.NoError(t, db.Insert(t.Context(), &slithub_repodeletion.RepoDeletion{RepoID: pull.RepoID}))
	assert.False(t, listed(nil), "pending deletion")
}
