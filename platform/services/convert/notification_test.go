// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package convert

import (
	"gitea.dev/modules/reqctx"            // slithub: BR-SEARCH-04-029
	"gitea.dev/modules/slithub/auditmeta" // slithub: BR-SEARCH-04-029
	"testing"

	activities_model "gitea.dev/models/activities"
	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestToNotificationThreadIncludesRepoForAccessibleUser(t *testing.T) {
	assert.NoError(t, unittest.PrepareTestDatabase())

	n := newRepoNotification(t, 1, 4)
	thread := ToNotificationThread(t.Context(), n)

	if assert.NotNil(t, thread.Repository) {
		assert.Equal(t, n.Repository.FullName(), thread.Repository.FullName)
		assert.Nil(t, thread.Repository.Permissions)
	}
}

func TestToNotificationThreadOmitsRepoWhenAccessRevoked(t *testing.T) {
	assert.NoError(t, unittest.PrepareTestDatabase())

	n := newRepoNotification(t, 2, 4)
	thread := ToNotificationThread(t.Context(), n)

	assert.Nil(t, thread.Repository)
}

func TestToNotificationThreadOmitsSubjectWhenAccessRevoked(t *testing.T) {
	assert.NoError(t, unittest.PrepareTestDatabase())

	ctx := t.Context()
	// repo 2 is private; user 4 has no access to it
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})
	assert.NoError(t, repo.LoadOwner(ctx))
	issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 4, RepoID: repo.ID})
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})

	n := &activities_model.Notification{
		ID:          12345,
		UserID:      user.ID,
		RepoID:      repo.ID,
		Status:      activities_model.NotificationStatusUnread,
		Source:      activities_model.NotificationSourceIssue,
		IssueID:     issue.ID,
		UpdatedUnix: timeutil.TimeStampNow(),
		Issue:       issue,
		Repository:  repo,
		User:        user,
	}

	thread := ToNotificationThread(ctx, n)

	// must not leak private issue metadata once access is revoked
	assert.Nil(t, thread.Repository)
	assert.Nil(t, thread.Subject)
}

func TestToNotificationThread(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())

	t.Run("issue notification", func(t *testing.T) {
		// Notification 1: source=issue, issue_id=1, status=unread
		n := unittest.AssertExistsAndLoadBean(t, &activities_model.Notification{ID: 1})
		require.NoError(t, n.LoadAttributes(t.Context()))

		thread := ToNotificationThread(t.Context(), n)
		assert.Equal(t, int64(1), thread.ID)
		assert.True(t, thread.Unread)
		assert.False(t, thread.Pinned)
		require.NotNil(t, thread.Subject)
		assert.Equal(t, api.NotifySubjectIssue, thread.Subject.Type)
		assert.Equal(t, api.NotifySubjectStateOpen, thread.Subject.State)
	})

	t.Run("pinned notification", func(t *testing.T) {
		// Notification 3: status=pinned
		n := unittest.AssertExistsAndLoadBean(t, &activities_model.Notification{ID: 3})
		require.NoError(t, n.LoadAttributes(t.Context()))

		thread := ToNotificationThread(t.Context(), n)
		assert.False(t, thread.Unread)
		assert.True(t, thread.Pinned)
	})

	t.Run("merged pull request returns merged state", func(t *testing.T) {
		// Issue 2 is a pull request; pull_request 1 has has_merged=true.
		issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 2})
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: issue.RepoID})

		n := &activities_model.Notification{
			ID:         999,
			UserID:     2,
			RepoID:     repo.ID,
			Status:     activities_model.NotificationStatusUnread,
			Source:     activities_model.NotificationSourcePullRequest,
			IssueID:    issue.ID,
			Issue:      issue,
			Repository: repo,
		}

		thread := ToNotificationThread(t.Context(), n)
		require.NotNil(t, thread.Subject)
		assert.Equal(t, api.NotifySubjectPull, thread.Subject.Type)
		assert.Equal(t, api.NotifySubjectStateMerged, thread.Subject.State)
	})

	t.Run("open pull request returns open state", func(t *testing.T) {
		// Issue 3 is a pull request; pull_request 2 has has_merged=false.
		issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 3})
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: issue.RepoID})

		n := &activities_model.Notification{
			ID:         998,
			UserID:     2,
			RepoID:     repo.ID,
			Status:     activities_model.NotificationStatusUnread,
			Source:     activities_model.NotificationSourcePullRequest,
			IssueID:    issue.ID,
			Issue:      issue,
			Repository: repo,
		}

		thread := ToNotificationThread(t.Context(), n)
		require.NotNil(t, thread.Subject)
		assert.Equal(t, api.NotifySubjectPull, thread.Subject.Type)
		assert.Equal(t, api.NotifySubjectStateOpen, thread.Subject.State)
	})
}

func newRepoNotification(t *testing.T, repoID, userID int64) *activities_model.Notification {
	t.Helper()

	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repoID})
	assert.NoError(t, repo.LoadOwner(ctx))
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: userID})

	return &activities_model.Notification{
		ID:          repoID*1000 + userID,
		UserID:      user.ID,
		RepoID:      repo.ID,
		Status:      activities_model.NotificationStatusUnread,
		Source:      activities_model.NotificationSourceRepository,
		UpdatedUnix: timeutil.TimeStampNow(),
		Repository:  repo,
		User:        user,
	}
}

func TestToNotificationThreadCommitNeedsActions(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}) // private organisation repository
	require.NoError(t, repo.LoadOwner(ctx))
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})           // team 2 // slithub: BR-SEARCH-04-029
	_, err := db.GetEngine(ctx).Exec("UPDATE team SET authorize = 0 WHERE id = 2") // the mode of a team lifts every unit
	require.NoError(t, err)
	setUnits := func(types ...unit.Type) {
		_, err := db.GetEngine(ctx).Where("team_id = 2").Delete(new(organization.TeamUnit))
		require.NoError(t, err)
		for _, ty := range types {
			require.NoError(t, db.Insert(ctx, &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: ty, AccessMode: perm.AccessModeRead}))
		}
	}
	n := &activities_model.Notification{ID: 4242, UserID: user.ID, RepoID: repo.ID, Source: activities_model.NotificationSourceCommit, CommitID: "abc123", Repository: repo, User: user}

	setUnits(unit.TypeCode)
	thread := ToNotificationThread(ctx, n)
	assert.NotNil(t, thread.Repository)
	assert.Nil(t, thread.Subject, "no Actions unit: the commit subject stays hidden")

	setUnits(unit.TypeCode, unit.TypeActions)
	thread = ToNotificationThread(ctx, n)
	require.NotNil(t, thread.Subject)
	assert.Equal(t, api.NotifySubjectCommit, thread.Subject.Type)
}

// slithub: BR-SEARCH-04-029 (LR-71: an issue or change request subject needs the read right of its own unit)
func TestToNotificationThreadSubjectNeedsItemUnit(t *testing.T) { // slithub: BR-SEARCH-04-029
	require.NoError(t, unittest.PrepareTestDatabase())                             // slithub: BR-SEARCH-04-029
	ctx := t.Context()                                                             // slithub: BR-SEARCH-04-029
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})     // slithub: BR-SEARCH-04-029
	require.NoError(t, repo.LoadOwner(ctx))                                        // slithub: BR-SEARCH-04-029
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})           // slithub: BR-SEARCH-04-029
	issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{RepoID: 3})   // slithub: BR-SEARCH-04-029
	_, err := db.GetEngine(ctx).Exec("UPDATE team SET authorize = 0 WHERE id = 2") // slithub: BR-SEARCH-04-029
	require.NoError(t, err)                                                        // slithub: BR-SEARCH-04-029
	for source, own := range map[activities_model.NotificationSource]unit.Type{    // slithub: BR-SEARCH-04-029
		activities_model.NotificationSourceIssue:       unit.TypeIssues,       // slithub: BR-SEARCH-04-029
		activities_model.NotificationSourcePullRequest: unit.TypePullRequests, // slithub: BR-SEARCH-04-029
	} { // slithub: BR-SEARCH-04-029
		n := &activities_model.Notification{ID: 4243, UserID: user.ID, RepoID: repo.ID, Source: source, IssueID: issue.ID, Issue: issue, Repository: repo, User: user} // slithub: BR-SEARCH-04-029
		for _, types := range [][]unit.Type{{unit.TypeCode}, {unit.TypeCode, own}} {                                                                                   // slithub: BR-SEARCH-04-029
			_, err = db.GetEngine(ctx).Where("team_id = 2").Delete(new(organization.TeamUnit)) // slithub: BR-SEARCH-04-029
			require.NoError(t, err)                                                            // slithub: BR-SEARCH-04-029
			for _, ty := range types {                                                         // slithub: BR-SEARCH-04-029
				require.NoError(t, db.Insert(ctx, &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: ty, AccessMode: perm.AccessModeRead})) // slithub: BR-SEARCH-04-029
			} // slithub: BR-SEARCH-04-029
			thread := ToNotificationThread(ctx, n)                  // slithub: BR-SEARCH-04-029
			assert.NotNil(t, thread.Repository)                     // slithub: BR-SEARCH-04-029
			assert.Equal(t, len(types) == 2, thread.Subject != nil) // slithub: BR-SEARCH-04-029
		} // slithub: BR-SEARCH-04-029
	} // slithub: BR-SEARCH-04-029
} // slithub: BR-SEARCH-04-029

// LR-71, delegated: a service account that only reads code gets no subject of the member's threads. // slithub: BR-SEARCH-04-029
func TestToNotificationThreadDelegatedSubject(t *testing.T) { // slithub: BR-SEARCH-04-029
	require.NoError(t, unittest.PrepareTestDatabase())                                                                                                                                                   // slithub: BR-SEARCH-04-029
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})                                                                                                                           // slithub: BR-SEARCH-04-029
	require.NoError(t, repo.LoadOwner(t.Context()))                                                                                                                                                      // slithub: BR-SEARCH-04-029
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})                                                                                                                               // slithub: BR-SEARCH-04-029
	issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 6})                                                                                                                             // slithub: BR-SEARCH-04-029
	_, err := db.GetEngine(t.Context()).Exec("UPDATE team SET authorize = 0 WHERE id = 2")                                                                                                               // slithub: BR-SEARCH-04-029
	require.NoError(t, err)                                                                                                                                                                              // slithub: BR-SEARCH-04-029
	_, err = db.GetEngine(t.Context()).Where("team_id = 2").Delete(new(organization.TeamUnit))                                                                                                           // slithub: BR-SEARCH-04-029
	require.NoError(t, err)                                                                                                                                                                              // slithub: BR-SEARCH-04-029
	require.NoError(t, db.Insert(t.Context(), &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: unit.TypeCode, AccessMode: perm.AccessModeRead}))                                                        // slithub: BR-SEARCH-04-029
	n := &activities_model.Notification{ID: 4244, UserID: member.ID, RepoID: repo.ID, Source: activities_model.NotificationSourceIssue, IssueID: issue.ID, Issue: issue, Repository: repo, User: member} // slithub: BR-SEARCH-04-029
	assert.NotNil(t, ToNotificationThread(t.Context(), n).Subject)                                                                                                                                       // slithub: BR-SEARCH-04-029
	ctx := reqctx.NewRequestContextForTest(t)                                                                                                                                                            // slithub: BR-SEARCH-04-029
	ctx.GetData()[auditmeta.DataKeyDelegate] = auditmeta.Delegate{ID: 4, MemberID: member.ID, OrgID: 3}                                                                                                  // slithub: BR-SEARCH-04-029
	thread := ToNotificationThread(ctx, n)                                                                                                                                                               // slithub: BR-SEARCH-04-029
	assert.NotNil(t, thread.Repository)                                                                                                                                                                  // slithub: BR-SEARCH-04-029
	assert.Nil(t, thread.Subject)                                                                                                                                                                        // slithub: BR-SEARCH-04-029
} // slithub: BR-SEARCH-04-029
