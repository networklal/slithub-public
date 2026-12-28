// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package reviewer

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func collaborate(t *testing.T, repoID, userID int64, mode perm.AccessMode) {
	_, err := db.GetEngine(t.Context()).Where("repo_id = ? AND user_id = ?", repoID, userID).Delete(new(repo_model.Collaboration))
	require.NoError(t, err)
	require.NoError(t, db.Insert(t.Context(), &repo_model.Collaboration{RepoID: repoID, UserID: userID, Mode: mode}))
	// permissions are read from the access table
	_, err = db.GetEngine(t.Context()).Where("repo_id = ? AND user_id = ?", repoID, userID).Delete(new(access_model.Access))
	require.NoError(t, err)
	require.NoError(t, db.Insert(t.Context(), &access_model.Access{RepoID: repoID, UserID: userID, Mode: mode}))
}

func TestCanChangeRequests(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}) // owner user 2
	user := func(id int64) *user_model.User { return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}) }
	collaborate(t, 1, 4, perm.AccessModeWrite)
	collaborate(t, 1, 5, perm.AccessModeRead)

	assert.True(t, CanChangeRequests(t.Context(), user(1), repo), "site administrator")
	assert.True(t, CanChangeRequests(t.Context(), user(2), repo), "owner")
	assert.True(t, CanChangeRequests(t.Context(), user(4), repo), "write collaborator")
	assert.False(t, CanChangeRequests(t.Context(), user(5), repo), "read collaborator")
	assert.False(t, CanChangeRequests(t.Context(), user(10), repo), "reader of a public repository")
	assert.False(t, CanChangeRequests(t.Context(), nil, repo))

	// organisation repository: a member of the owners team writes, a user outside the organisation does not
	orgRepo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	assert.True(t, CanChangeRequests(t.Context(), user(2), orgRepo), "owners team member")
	assert.False(t, CanChangeRequests(t.Context(), user(10), orgRepo), "outsider")
}

func TestAuthorMayReRequest(t *testing.T) {
	author := &user_model.User{ID: 7}
	issue := &issues_model.Issue{PosterID: 7, IsPull: true, PullRequest: &issues_model.PullRequest{}}
	review := func(typ issues_model.ReviewType) *issues_model.Review {
		return &issues_model.Review{Type: typ, ReviewerID: 9}
	}
	for _, typ := range []issues_model.ReviewType{issues_model.ReviewTypeApprove, issues_model.ReviewTypeReject, issues_model.ReviewTypeComment} {
		assert.True(t, AuthorMayReRequest(author, issue, review(typ)), typ)
	}
	assert.False(t, AuthorMayReRequest(author, issue, review(issues_model.ReviewTypeRequest)))
	assert.False(t, AuthorMayReRequest(&user_model.User{ID: 8}, issue, review(issues_model.ReviewTypeApprove)), "not the author")
	assert.False(t, AuthorMayReRequest(nil, issue, review(issues_model.ReviewTypeApprove)))
	assert.False(t, AuthorMayReRequest(author, &issues_model.Issue{PosterID: 7, IsClosed: true}, review(issues_model.ReviewTypeApprove)), "closed")
	assert.False(t, AuthorMayReRequest(author, issue, &issues_model.Review{Type: issues_model.ReviewTypeApprove, ReviewerTeamID: 3}), "team row")
}

// TestCanChangeRequestsTeams: X18a I-6 (RX-16). Access through a team: a team with read on change requests does not
// let its member request reviews, a team with write does. Fixtures from models only (no services/org: import cycle).
func TestCanChangeRequestsTeams(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	orgRepo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}) // organisation 3
	newUser := func(name string) *user_model.User {
		u := &user_model.User{Name: name, LowerName: name, Email: name + "@example.com", IsActive: true, Type: user_model.UserTypeIndividual}
		require.NoError(t, db.Insert(ctx, u))
		return u
	}
	reader, writer := newUser("x18a-team-reader"), newUser("x18a-team-writer")
	assert.False(t, CanChangeRequests(ctx, reader, orgRepo), "guard: no access before the membership")
	assert.False(t, CanChangeRequests(ctx, writer, orgRepo), "guard: no access before the membership")

	join := func(name string, mode perm.AccessMode, u *user_model.User) {
		team := &organization.Team{OrgID: 3, LowerName: name, Name: name, AccessMode: perm.AccessModeRead}
		require.NoError(t, db.Insert(ctx, team))
		require.NoError(t, db.Insert(ctx, &organization.TeamUnit{OrgID: 3, TeamID: team.ID, Type: unit.TypeCode, AccessMode: perm.AccessModeRead}))
		require.NoError(t, db.Insert(ctx, &organization.TeamUnit{OrgID: 3, TeamID: team.ID, Type: unit.TypePullRequests, AccessMode: mode}))
		require.NoError(t, organization.AddTeamRepo(ctx, 3, team.ID, orgRepo.ID))
		require.NoError(t, db.Insert(ctx, &organization.OrgUser{UID: u.ID, OrgID: 3}))
		require.NoError(t, db.Insert(ctx, &organization.TeamUser{OrgID: 3, TeamID: team.ID, UID: u.ID}))
	}
	join("x18a-read-team", perm.AccessModeRead, reader)
	join("x18a-write-team", perm.AccessModeWrite, writer)
	assert.False(t, CanChangeRequests(ctx, reader, orgRepo), "read team")
	assert.True(t, CanChangeRequests(ctx, writer, orgRepo), "write team")
}
