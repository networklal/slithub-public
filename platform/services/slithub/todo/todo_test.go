// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package todo

import (
	"fmt"
	"sync"
	"testing"

	actions_model "gitea.dev/models/actions"
	activities_model "gitea.dev/models/activities"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	group_model "gitea.dev/models/slithub/group"
	slithub_oauthapproval "gitea.dev/models/slithub/oauthapproval"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/notifications"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func user(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func rowsOf(t *testing.T, userID int64, cond string, args ...any) []*activities_model.Notification {
	var out []*activities_model.Notification
	require.NoError(t, db.GetEngine(t.Context()).Where("user_id = ?", userID).And(cond, args...).Find(&out))
	return out
}

func setStatus(t *testing.T, id int64, s activities_model.NotificationStatus) {
	_, err := db.GetEngine(t.Context()).ID(id).Cols("status").Update(&activities_model.Notification{Status: s})
	require.NoError(t, err)
}

func TestPipelineFailed(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	require.NoError(t, db.Insert(ctx, &repo_model.Collaboration{RepoID: 1, UserID: 4, Mode: perm.AccessModeWrite}))
	n := new(notifier)
	commit := func(u int64, sha string) []*activities_model.Notification {
		return rowsOf(t, u, "repo_id = 1 AND source = ? AND commit_id = ?", activities_model.NotificationSourceCommit, sha)
	}
	fail := func(sender *user_model.User, sha string, triggered int64) {
		n.WorkflowRunStatusUpdate(ctx, repo, sender, &actions_model.ActionRun{Status: actions_model.StatusFailure, CommitSHA: sha, TriggerUserID: triggered})
	}

	fail(user(t, 2), "sha-a", 2)
	require.Len(t, commit(2, "sha-a"), 1)
	assert.Equal(t, activities_model.NotificationStatusUnread, commit(2, "sha-a")[0].Status)

	n.WorkflowRunStatusUpdate(ctx, repo, user(t, 2), &actions_model.ActionRun{Status: actions_model.StatusSuccess, CommitSHA: "sha-ok"})
	assert.Empty(t, commit(2, "sha-ok"), "a successful run raises nothing")

	fail(user(t, 4), "sha-b", 2) // run triggered by user 2, re-run by user 4: the row goes to the sender
	assert.Len(t, commit(4, "sha-b"), 1)
	assert.Empty(t, commit(2, "sha-b"))

	setStatus(t, commit(2, "sha-a")[0].ID, activities_model.NotificationStatusRead)
	fail(user(t, 2), "sha-a", 2) // a second failure of the same commit keeps one row, unread again
	require.Len(t, commit(2, "sha-a"), 1)
	assert.Equal(t, activities_model.NotificationStatusUnread, commit(2, "sha-a")[0].Status)

	repo2 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2}) // private, user 5 has no access
	n.WorkflowRunStatusUpdate(ctx, repo2, user(t, 5), &actions_model.ActionRun{Status: actions_model.StatusFailure, CommitSHA: "sha-c"})
	assert.Empty(t, rowsOf(t, 5, "source = ?", activities_model.NotificationSourceCommit))
	for _, s := range []*user_model.User{nil, {ID: -2}, {ID: 99, Type: user_model.UserTypeBot}} {
		fail(s, "sha-d", 2)
	}
	var cnt int64
	cnt, err := db.GetEngine(ctx).Where("commit_id = ?", "sha-d").Count(new(activities_model.Notification))
	require.NoError(t, err)
	assert.Zero(t, cnt, "nil, the actions user and a bot get none")
}

func TestConflictRaised(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2}) // issue 3, poster 1, not merged
	_, err := db.GetEngine(ctx).Where("issue_id = ?", pr.IssueID).Delete(new(activities_model.Notification))
	require.NoError(t, err)
	check := func(status issues_model.PullRequestStatus, files []string) (bool, int64) {
		pr.Status, pr.ConflictedFiles = status, files
		was := PrepareConflictCheck(ctx, pr)
		updated, err := pr.UpdateColsIfNotMerged(ctx, "status", "conflicted_files")
		require.NoError(t, err)
		ConflictRaised(ctx, pr, was, updated)
		return was, updated
	}
	row := func() []*activities_model.Notification { return rowsOf(t, 1, "issue_id = ?", pr.IssueID) }

	was, _ := check(issues_model.PullRequestStatusMergeable, nil)
	assert.False(t, was, "an empty stored list is no conflict")
	assert.Empty(t, row(), "a mergeable result writes nothing")

	was, _ = check(issues_model.PullRequestStatusConflict, []string{"a.txt"})
	assert.False(t, was)
	require.Len(t, row(), 1, "a transition into conflict raises the author's to-do")
	assert.Equal(t, activities_model.NotificationStatusUnread, row()[0].Status)

	setStatus(t, row()[0].ID, activities_model.NotificationStatusRead)
	was, _ = check(issues_model.PullRequestStatusConflict, []string{"a.txt"})
	assert.True(t, was, "the stored list is not empty")
	assert.Equal(t, activities_model.NotificationStatusRead, row()[0].Status, "a recheck that stays in conflict leaves a done to-do done")

	pr.Status, pr.ConflictedFiles = issues_model.PullRequestStatusMergeable, []string{"stale"}
	PrepareConflictCheck(ctx, pr)
	assert.Nil(t, pr.ConflictedFiles, "a non-conflict result clears the in-memory list")
	pr.Status = issues_model.PullRequestStatusConflict
	check(issues_model.PullRequestStatusMergeable, nil) // conflict, then mergeable (stores the empty list) ...
	check(issues_model.PullRequestStatusConflict, []string{"b.txt"})
	assert.Equal(t, activities_model.NotificationStatusUnread, row()[0].Status, "... then conflict raises again")

	merged := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 1}) // has_merged
	merged.Status, merged.ConflictedFiles = issues_model.PullRequestStatusConflict, []string{"c.txt"}
	updated, err := merged.UpdateColsIfNotMerged(ctx, "status", "conflicted_files")
	require.NoError(t, err)
	require.Zero(t, updated)
	ConflictRaised(ctx, merged, false, updated)
	assert.Empty(t, rowsOf(t, 1, "issue_id = ?", merged.IssueID), "a merged change request writes nothing")
}

func TestManual(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 1})
	u4 := user(t, 4)
	_, err := db.GetEngine(ctx).Where("issue_id = ? AND user_id = ?", issue.ID, u4.ID).Delete(new(activities_model.Notification))
	require.NoError(t, err)
	row := func() *activities_model.Notification {
		n, err := activities_model.GetIssueNotification(ctx, u4.ID, issue.ID)
		require.NoError(t, err)
		return n
	}

	added, err := Add(ctx, u4, issue)
	require.NoError(t, err)
	assert.True(t, added)
	assert.Equal(t, activities_model.NotificationStatusUnread, row().Status)

	setStatus(t, row().ID, activities_model.NotificationStatusPinned)
	added, err = Add(ctx, u4, issue)
	require.NoError(t, err)
	assert.True(t, added)
	assert.Equal(t, activities_model.NotificationStatusPinned, row().Status, "add keeps a pinned row")

	require.NoError(t, Done(ctx, u4, issue))
	assert.Equal(t, activities_model.NotificationStatusRead, row().Status, "done gives read from pinned")
	require.NoError(t, Done(ctx, u4, issue)) // a read row is a no-op
	assert.Equal(t, activities_model.NotificationStatusRead, row().Status)

	_, err = Add(ctx, u4, issue)
	require.NoError(t, err)
	assert.Equal(t, activities_model.NotificationStatusUnread, row().Status, "add after done gives unread")
	require.NoError(t, notifications.MarkAllRead(ctx, u4))
	assert.Equal(t, activities_model.NotificationStatusRead, row().Status, "mark all completes a manual to-do")
	require.NoError(t, Done(ctx, u4, issue))

	setStatus(t, row().ID, activities_model.NotificationStatusRead)
	_, err = db.GetEngine(ctx).Where("user_id = ? AND repo_id = ?", u4.ID, issue.RepoID).Delete(new(repo_model.Watch))
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &repo_model.Watch{UserID: u4.ID, RepoID: issue.RepoID, Mode: repo_model.WatchModeDont}))
	added, err = Add(ctx, u4, issue)
	require.NoError(t, err)
	assert.False(t, added, "a muted repository gives no to-do, even with an older row")
	assert.Equal(t, activities_model.NotificationStatusRead, row().Status)

	private := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 4}) // repository 2 is private
	_, err = Add(ctx, user(t, 5), private)
	assert.ErrorIs(t, err, ErrNoAccess)
	assert.Empty(t, rowsOf(t, 5, "issue_id = ?", private.ID))

	none := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 2})
	require.NoError(t, Done(ctx, u4, none)) // no row: no change
}

func TestAccessRequests(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Exec("INSERT INTO oauth2_grant (user_id, application_id, counter, scope, created_unix, updated_unix) VALUES (4, 2, 1, '', 1, 1)")
	require.NoError(t, err)
	require.NoError(t, slithub_oauthapproval.UpsertRequest(ctx, 3, 2, 4, "need ci"))

	got, err := AccessRequests(ctx, user(t, 2), allowAll) // user 2 owns organisation 3
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "user4", got[0].Member)
	assert.Equal(t, "org3", got[0].Org)
	assert.NotEmpty(t, got[0].App)
	got, err = AccessRequests(ctx, user(t, 4), allowAll) // a member who is not an owner
	require.NoError(t, err)
	assert.Empty(t, got)

	// an organisation that refuses (SSO, IP allow list: the web boundary decides) is concealed (RS-17)
	got, err = AccessRequests(ctx, user(t, 2), func(orgID int64) bool { return orgID == 3 })
	require.NoError(t, err)
	assert.Empty(t, got)

	_, err = slithub_oauthapproval.DeleteRequests(ctx, 3, 2) // decided
	require.NoError(t, err)
	got, err = AccessRequests(ctx, user(t, 2), allowAll)
	require.NoError(t, err)
	assert.Empty(t, got)

	for i := range MaxOrgs + 1 {
		team := &organization.Team{OrgID: int64(1000 + i), LowerName: "owners", Name: "Owners", AccessMode: perm.AccessModeOwner}
		require.NoError(t, db.Insert(ctx, team))
		require.NoError(t, db.Insert(ctx, &organization.TeamUser{OrgID: team.OrgID, TeamID: team.ID, UID: 15}))
	}
	ids, err := ownedOrgIDs(ctx, user(t, 15))
	require.NoError(t, err)
	assert.Len(t, ids, MaxOrgs, "51 organisations read as 50")
}

// allowAll is the explicit "no organisation refuses" policy; a nil one refuses every candidate.
func allowAll(int64) bool { return false }

func TestAccessRequestsNilRefusalFailsClosed(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, slithub_oauthapproval.UpsertRequest(ctx, 3, 2, 4, "need ci"))
	got, err := AccessRequests(ctx, user(t, 2), allowAll)
	require.NoError(t, err)
	require.Len(t, got, 1)
	got, err = AccessRequests(ctx, user(t, 2), nil)
	require.NoError(t, err)
	assert.Empty(t, got)
}

// A parent with far more subgroups than MaxOrgs yields at most MaxOrgs IDs, the first by lower segment.
func TestOwnedOrgIDsWideParentBounded(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	for i := range 4 * MaxOrgs {
		require.NoError(t, db.Insert(ctx, &group_model.GroupTree{OrgID: int64(5000 + i), ParentID: 3, Segment: fmt.Sprintf("s%03d", i), LowerSegment: fmt.Sprintf("s%03d", i), Depth: 2}))
	}
	ids, err := ownedOrgIDs(ctx, user(t, 2))
	require.NoError(t, err)
	require.Len(t, ids, MaxOrgs)
	assert.Equal(t, int64(5000), ids[1], "children follow in lower segment order")
	assert.Equal(t, int64(5000+MaxOrgs-2), ids[MaxOrgs-1])
}

func TestSubgroupIDsLimit(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	for i := range 4 * MaxOrgs {
		require.NoError(t, db.Insert(ctx, &group_model.GroupTree{OrgID: int64(5000 + i), ParentID: 3, Segment: fmt.Sprintf("s%03d", i), LowerSegment: fmt.Sprintf("s%03d", i), Depth: 2}))
	}
	ids, err := subgroupIDs(ctx, 3, MaxOrgs)
	require.NoError(t, err)
	assert.Len(t, ids, MaxOrgs, "the query carries the LIMIT")
}

func TestAccessRequestsCap(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	for i := range MaxRequests + 5 {
		a := &auth_model.OAuth2Application{UID: 4, Name: fmt.Sprintf("capapp%02d", i), ClientID: fmt.Sprintf("cap-client-%d", i)}
		require.NoError(t, db.Insert(ctx, a))
		app := a.ID
		_, err := db.GetEngine(ctx).Exec("INSERT INTO oauth2_grant (user_id, application_id, counter, scope, created_unix, updated_unix) VALUES (4, ?, 1, '', 1, 1)", app)
		require.NoError(t, err)
		require.NoError(t, slithub_oauthapproval.UpsertRequest(ctx, 3, app, 4, "need ci"))
	}
	got, err := AccessRequests(ctx, user(t, 2), allowAll)
	require.NoError(t, err)
	assert.Len(t, got, MaxRequests)
	// exactly the first MaxRequests in the ruled order (org, creation time, request ID); the query itself is limited
	for i := 1; i < len(got); i++ {
		assert.LessOrEqual(t, got[i-1].App, got[i].App, "capapp names rise with the request order")
	}
	assert.Equal(t, "capapp00", got[0].App)
	assert.Equal(t, fmt.Sprintf("capapp%02d", MaxRequests-1), got[MaxRequests-1].App)
}

func TestBulk(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	u2, u4 := user(t, 2), user(t, 4)
	mk := func(uid int64, issueID int64, s activities_model.NotificationStatus) int64 {
		n := &activities_model.Notification{UserID: uid, RepoID: 1, Status: s, Source: activities_model.NotificationSourceIssue, IssueID: issueID, UpdatedBy: 1}
		require.NoError(t, db.Insert(ctx, n))
		return n.ID
	}
	mine := mk(2, 9001, activities_model.NotificationStatusUnread)
	theirs := mk(4, 9002, activities_model.NotificationStatusUnread)
	status := func(id int64) activities_model.NotificationStatus {
		n, err := activities_model.GetNotificationByID(ctx, id)
		require.NoError(t, err)
		return n.Status
	}
	require.NoError(t, Bulk(ctx, u2, []int64{mine, theirs}, false))
	assert.Equal(t, activities_model.NotificationStatusRead, status(mine))
	assert.Equal(t, activities_model.NotificationStatusUnread, status(theirs), "another user's ID is ignored")
	require.NoError(t, Bulk(ctx, u2, []int64{mine, theirs}, true))
	assert.Equal(t, activities_model.NotificationStatusUnread, status(mine), "restore sets unread")

	ids := make([]int64, 0, MaxIDs+1)
	for i := range MaxIDs + 1 {
		ids = append(ids, mk(4, int64(9100+i), activities_model.NotificationStatusUnread))
	}
	require.NoError(t, Bulk(ctx, u4, ids, false))
	assert.Equal(t, activities_model.NotificationStatusRead, status(ids[MaxIDs-1]))
	assert.Equal(t, activities_model.NotificationStatusUnread, status(ids[MaxIDs]), "101 IDs read as 100")
}

// TestTodoOptions: the list, its count, its selector and the REST value agree on pending repositories (A-379 items 6, 7).
func TestTodoOptions(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	u2 := user(t, 2)
	_, err := db.GetEngine(ctx).Where("user_id = ?", 2).Delete(new(activities_model.Notification))
	require.NoError(t, err)
	mk := func(repo, issue int64, s activities_model.NotificationStatus) {
		require.NoError(t, db.Insert(ctx, &activities_model.Notification{UserID: 2, RepoID: repo, Status: s, Source: activities_model.NotificationSourceIssue, IssueID: issue, UpdatedBy: 1}))
	}
	mk(1, 1, activities_model.NotificationStatusUnread)
	mk(1, 2, activities_model.NotificationStatusPinned)
	mk(2, 4, activities_model.NotificationStatusUnread)
	mk(1, 3, activities_model.NotificationStatusRead)
	todo := []activities_model.NotificationStatus{activities_model.NotificationStatusUnread, activities_model.NotificationStatusPinned}
	list := func(repo string) (int64, int, []string) {
		l, err := NewList(ctx, u2, func(o activities_model.FindNotificationOptions) db.FindOptions { return o }, todo, repo)
		require.NoError(t, err)
		n, err := l.Count(ctx)
		require.NoError(t, err)
		rows, err := l.Find(ctx, 1, 20)
		require.NoError(t, err)
		return n, len(rows), l.Repos
	}
	n, rows, repos := list("")
	assert.EqualValues(t, 3, n, "unread plus pinned")
	assert.Equal(t, 3, rows)
	assert.Equal(t, []string{"user2/repo1", "user2/repo2"}, repos)
	n, rows, _ = list("user2/repo1")
	assert.EqualValues(t, 2, n)
	assert.Equal(t, 2, rows)
	n, rows, _ = list("user2/nothere")
	assert.Zero(t, n, "an unknown filter gives an empty list")
	assert.Zero(t, rows)

	require.NoError(t, slithub_repodeletion_model.Insert(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: 2, DeletedBy: 2, DueUnix: 1 << 40}))
	n, rows, repos = list("")
	assert.EqualValues(t, 2, n, "a pending repository leaves the count")
	assert.Equal(t, 2, rows)
	assert.Equal(t, []string{"user2/repo1"}, repos, "and the selector")
	rest, err := db.Count[activities_model.Notification](ctx, NotPending(activities_model.FindNotificationOptions{UserID: 2, Status: todo}))
	require.NoError(t, err)
	assert.EqualValues(t, 2, rest, "and the REST value")
	n, _, _ = list("user2/repo2")
	assert.Zero(t, n)

	require.NoError(t, slithub_repodeletion_model.Delete(ctx, 2)) // restored: the same row and status come back
	n, _, repos = list("")
	assert.EqualValues(t, 3, n)
	assert.Equal(t, []string{"user2/repo1", "user2/repo2"}, repos)
	var back activities_model.Notification
	has, err := db.GetEngine(ctx).Where("user_id = 2 AND repo_id = 2").Get(&back)
	require.NoError(t, err)
	require.True(t, has)
	assert.Equal(t, activities_model.NotificationStatusUnread, back.Status)
}

func TestMarkViewed(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	u4 := user(t, 4)
	issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 1})
	_, err := db.GetEngine(ctx).Where("issue_id = ? AND user_id = 4", issue.ID).Delete(new(activities_model.Notification))
	require.NoError(t, err)
	_, err = Add(ctx, u4, issue)
	require.NoError(t, err)
	sess := &mapSession{m: map[any]any{}}
	MarkAdded(sess, issue.ID)
	data := map[string]any{}
	require.NoError(t, MarkViewed(ctx, data, sess, u4.ID, issue.ID))
	n, err := activities_model.GetIssueNotification(ctx, u4.ID, issue.ID)
	require.NoError(t, err)
	assert.Equal(t, activities_model.NotificationStatusUnread, n.Status, "the first view after an add keeps the to-do")
	require.NoError(t, MarkViewed(ctx, data, sess, u4.ID, issue.ID)) // the second read site of the same request
	n, err = activities_model.GetIssueNotification(ctx, u4.ID, issue.ID)
	require.NoError(t, err)
	assert.Equal(t, activities_model.NotificationStatusUnread, n.Status, "a change request page reads at two sites")
	require.NoError(t, MarkViewed(ctx, map[string]any{}, sess, u4.ID, issue.ID)) // the next request
	n, err = activities_model.GetIssueNotification(ctx, u4.ID, issue.ID)
	require.NoError(t, err)
	assert.Equal(t, activities_model.NotificationStatusRead, n.Status, "a second view reads it")
}

type mapSession struct{ m map[any]any }

func (s *mapSession) Set(k, v any) error { s.m[k] = v; return nil }
func (s *mapSession) Get(k any) any      { return s.m[k] }
func (s *mapSession) Delete(k any) error { delete(s.m, k); return nil }
func (s *mapSession) ID() string         { return "" }
func (s *mapSession) Release() error     { return nil }
func (s *mapSession) Flush() error       { s.m = map[any]any{}; return nil }

func TestAccessRequestsApproval(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, slithub_oauthapproval.UpsertRequest(ctx, 3, 2, 4, "need ci"))
	require.NoError(t, slithub_oauthapproval.UpsertRequest(ctx, 3, 9999, 4, "gone")) // application 9999 does not exist
	count := func() int {
		got, err := AccessRequests(ctx, user(t, 2), allowAll)
		require.NoError(t, err)
		return len(got)
	}
	assert.Equal(t, 1, count(), "a pending request counts; the one of a deleted application does not")
	for _, state := range []string{slithub_oauthapproval.StateApproved, slithub_oauthapproval.StateDenied, slithub_oauthapproval.StatePending} {
		require.NoError(t, slithub_oauthapproval.SetState(ctx, 3, 2, state, 2))
		want := 0
		if state == slithub_oauthapproval.StatePending {
			want = 1
		}
		assert.Equal(t, want, count(), "state %s", state)
	}
}

func TestAccessRequestsInherited(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &group_model.GroupTree{OrgID: 17, ParentID: 3, Segment: "sub", LowerSegment: "sub", Depth: 2}))
	// user 2 owns group 3 and no team of group 17; the request is filed at subgroup 17
	require.NoError(t, slithub_oauthapproval.UpsertRequest(ctx, 17, 2, 4, "need ci"))
	got, err := AccessRequests(ctx, user(t, 2), allowAll)
	require.NoError(t, err)
	require.Len(t, got, 1, "an owner of the parent group sees the subgroup's request")
	assert.Equal(t, "org17", got[0].Org)

	restricted := *user(t, 2)
	restricted.IsRestricted = true
	got, err = AccessRequests(ctx, &restricted, allowAll)
	require.NoError(t, err)
	assert.Empty(t, got, "a restricted owner gets no inheritance")

	got, err = AccessRequests(ctx, user(t, 2), func(orgID int64) bool { return orgID == 17 }) // SSO enforced on the subgroup, no session
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestFilterUnits(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})     // private organisation repository
	_, err := db.GetEngine(ctx).Exec("UPDATE team SET authorize = 0 WHERE id = 2") // the mode of a team lifts every unit
	require.NoError(t, err)
	setUnits := func(types ...unit.Type) {
		_, err := db.GetEngine(ctx).Where("team_id = 2").Delete(new(organization.TeamUnit))
		require.NoError(t, err)
		for _, ty := range types {
			require.NoError(t, db.Insert(ctx, &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: ty, AccessMode: perm.AccessModeRead}))
		}
	}
	u4 := user(t, 4) // member of team 2 only
	nl := activities_model.NotificationList{
		{ID: 1, RepoID: 3, Repository: repo, Source: activities_model.NotificationSourceIssue},
		{ID: 2, RepoID: 3, Repository: repo, Source: activities_model.NotificationSourcePullRequest},
		{ID: 3, RepoID: 3, Repository: repo, Source: activities_model.NotificationSourceCommit, CommitID: "abc"},
		{ID: 4, RepoID: 3, Repository: repo, Source: activities_model.NotificationSourceRepository},
	}
	ids := func() []int64 {
		var out []int64
		for _, n := range FilterUnits(ctx, u4, nl) {
			out = append(out, n.ID)
		}
		return out
	}
	setUnits(unit.TypeCode, unit.TypeIssues)
	assert.Equal(t, []int64{1, 4}, ids(), "Code and Issues: the change request and the commit row go")
	setUnits(unit.TypeCode, unit.TypeIssues, unit.TypeActions)
	assert.Equal(t, []int64{1, 3, 4}, ids(), "with Actions the commit row stays")
	setUnits(unit.TypeCode, unit.TypeIssues, unit.TypePullRequests)
	assert.Equal(t, []int64{1, 2, 4}, ids(), "Actions removed again: the commit row goes")
}

func TestPipelineFailedConcurrent(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	u2 := user(t, 2)
	for round := range 10 { // a race shows only now and then: ten commits, eight starters each, released together
		sha := fmt.Sprintf("sha-race-%d", round)
		var wg sync.WaitGroup
		start := make(chan struct{})
		errs := make([]error, 8)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				errs[i] = PipelineFailed(ctx, repo, u2, sha)
			}()
		}
		close(start)
		wg.Wait()
		for _, err := range errs {
			require.NoError(t, err)
		}
		rows := rowsOf(t, 2, "repo_id = 1 AND source = ? AND commit_id = ?", activities_model.NotificationSourceCommit, sha)
		require.Len(t, rows, 1, "eight concurrent failures of one commit leave one row")
		assert.Equal(t, activities_model.NotificationStatusUnread, rows[0].Status)
	}
}

func TestConflictRaisedActionsAuthor(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2}) // issue 3 of repository 1
	_, err := db.GetEngine(ctx).Where("issue_id = ?", pr.IssueID).Delete(new(activities_model.Notification))
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Where("user_id = 4 AND repo_id = 1").Delete(new(repo_model.Watch))
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &repo_model.Watch{UserID: 4, RepoID: 1, Mode: repo_model.WatchModeNormal}))
	_, err = db.GetEngine(ctx).ID(pr.IssueID).Cols("poster_id").Update(&issues_model.Issue{PosterID: -2}) // the actions user
	require.NoError(t, err)
	pr.Issue = nil
	pr.Status = issues_model.PullRequestStatusConflict
	ConflictRaised(ctx, pr, false, 1)
	var cnt int64
	cnt, err = db.GetEngine(ctx).Where("issue_id = ?", pr.IssueID).Count(new(activities_model.Notification))
	require.NoError(t, err)
	assert.Zero(t, cnt, "an author of 0 or less must not broadcast to the watchers")

	_, err = db.GetEngine(ctx).ID(pr.IssueID).Cols("poster_id").Update(&issues_model.Issue{PosterID: 1})
	require.NoError(t, err)
	pr.Issue = nil
	ConflictRaised(ctx, pr, false, 1)
	assert.Len(t, rowsOf(t, 1, "issue_id = ?", pr.IssueID), 1, "a positive author still gets exactly one row")
	cnt, err = db.GetEngine(ctx).Where("issue_id = ?", pr.IssueID).Count(new(activities_model.Notification))
	require.NoError(t, err)
	assert.EqualValues(t, 1, cnt)
}
