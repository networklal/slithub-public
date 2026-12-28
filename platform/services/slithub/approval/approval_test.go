// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package approval

import (
	"context"
	"net/url"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	perm_model "gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	approval_model "gitea.dev/models/slithub/approval"
	mergerule_model "gitea.dev/models/slithub/mergerule"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	pull_service "gitea.dev/services/pull"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixture issue 3 is an open change request of repository 1 (poster 1, target master); users 2 and 5 are other
// people. Its fixture reviews are removed.
func prepare(t *testing.T) (*issues_model.Issue, *issues_model.PullRequest) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace(nil)
	_, err := db.GetEngine(t.Context()).Where("issue_id = ?", 3).Delete(new(issues_model.Review))
	require.NoError(t, err)
	issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 3})
	require.NoError(t, issue.LoadPullRequest(t.Context()))
	require.NoError(t, issue.LoadRepo(t.Context()))
	// the reviewers may write, as the eligible users of BR-CR-04-007 Rule 2
	for _, user := range []int64{4, 5} {
		_, err = db.GetEngine(t.Context()).Where("user_id = ? AND repo_id = ?", user, issue.RepoID).Delete(new(access_model.Access))
		require.NoError(t, err)
		require.NoError(t, db.Insert(t.Context(), &access_model.Access{UserID: user, RepoID: issue.RepoID, Mode: perm_model.AccessModeWrite}))
	}
	return issue, issue.PullRequest
}

func review(t *testing.T, issue *issues_model.Issue, reviewer int64, typ issues_model.ReviewType, official, dismissed bool) *issues_model.Review {
	require.NoError(t, issue.PullRequest.LoadBaseRepo(t.Context()))
	head, err := git.GetFullCommitID(t.Context(), issue.PullRequest.BaseRepo, issue.PullRequest.GetGitHeadRefName()) // approvals are of the head (BR-CR-04-020)
	require.NoError(t, err)
	r := &issues_model.Review{Type: typ, ReviewerID: reviewer, IssueID: issue.ID, Official: official, Dismissed: dismissed, CommitID: head}
	require.NoError(t, db.Insert(t.Context(), r))
	return r
}

func protect(t *testing.T, issue *issues_model.Issue, pb *git_model.ProtectedBranch) {
	pb.RepoID, pb.RuleName = issue.RepoID, "master"
	require.NoError(t, git_model.UpdateProtectBranch(t.Context(), issue.Repo, pb, git_model.WhitelistOptions{}))
}

func name(t *testing.T, id int64) string {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}).Name
}

func TestBlockingReviewers(t *testing.T) {
	issue, pr := prepare(t)
	review(t, issue, 5, issues_model.ReviewTypeReject, true, false)
	review(t, issue, 2, issues_model.ReviewTypeReject, true, false)
	review(t, issue, 2, issues_model.ReviewTypeReject, true, false)  // two rejects of one reviewer give one name
	review(t, issue, 4, issues_model.ReviewTypeReject, false, false) // unofficial
	review(t, issue, 8, issues_model.ReviewTypeReject, true, true)   // dismissed
	review(t, issue, 9, issues_model.ReviewTypeApprove, true, false) // an approval

	names, err := BlockingReviewers(t.Context(), pr)
	require.NoError(t, err)
	assert.Equal(t, []string{name(t, 2), name(t, 5)}, names)
}

func TestUnmetAndDetect(t *testing.T) {
	issue, pr := prepare(t)
	ctx := t.Context()

	got, err := Unmet(ctx, pr)
	require.NoError(t, err)
	assert.Empty(t, got, "no rule: nothing unmet")

	protect(t, issue, &git_model.ProtectedBranch{RequiredApprovals: 1, BlockOnRejectedReviews: true})
	got, err = Unmet(ctx, pr)
	require.NoError(t, err)
	assert.Equal(t, []string{ReasonApprovals}, got)

	review(t, issue, 5, issues_model.ReviewTypeReject, true, false)
	got, err = Unmet(ctx, pr)
	require.NoError(t, err)
	assert.Equal(t, []string{ReasonApprovals, ReasonChangesRequested}, got, "both, in the order of the check")

	for _, c := range []struct {
		force bool
		check pull_service.MergeCheckType
		want  []string
	}{
		{true, pull_service.MergeCheckTypeGeneral, got},
		{false, pull_service.MergeCheckTypeGeneral, nil},
		{true, pull_service.MergeCheckTypeAuto, nil},
		{true, pull_service.MergeCheckTypeManually, nil},
	} {
		d, err := Detect(ctx, pr, c.force, c.check)
		require.NoError(t, err)
		assert.Equal(t, c.want, d, "force %v check %v", c.force, c.check)
	}

	review(t, issue, 4, issues_model.ReviewTypeApprove, true, false) // user 9 of the fixtures is inactive
	_, err = db.GetEngine(ctx).Table("review").Where("type = ? AND issue_id = ?", issues_model.ReviewTypeReject, issue.ID).Update(map[string]any{"dismissed": true})
	require.NoError(t, err)
	d, err := Detect(ctx, pr, true, pull_service.MergeCheckTypeGeneral)
	require.NoError(t, err)
	assert.Empty(t, d, "a forced merge that met every requirement is no override")
}

func TestRecordAndForIssue(t *testing.T) {
	issue, pr := prepare(t)
	ctx := t.Context()
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	events := func() int64 {
		n, err := db.GetEngine(ctx).Where("action = ?", string(ActionMergeOverride)).Count(new(audit_model.Event))
		require.NoError(t, err)
		return n
	}

	require.NoError(t, Record(ctx, doer, pr, nil))
	assert.Zero(t, events(), "empty reasons write nothing")
	o, err := approval_model.GetMergeOverride(ctx, issue.ID)
	require.NoError(t, err)
	assert.Nil(t, o)

	require.NoError(t, Record(ctx, doer, pr, []string{ReasonApprovals, ReasonChangesRequested}))
	assert.EqualValues(t, 1, events())
	o, err = approval_model.GetMergeOverride(ctx, issue.ID)
	require.NoError(t, err)
	require.NotNil(t, o)
	assert.Equal(t, "approvals,changes_requested", o.Reasons)
	assert.Equal(t, doer.ID, o.DoerID)

	// a failing insert (second row for the change request) writes no second event
	assert.Error(t, Record(ctx, doer, pr, []string{ReasonOther}))
	assert.EqualValues(t, 1, events(), "the event rolled back with the row")

	v, err := ForIssue(ctx, issue)
	require.NoError(t, err)
	assert.Nil(t, v, "not merged: no entry")
	pr.HasMerged = true
	v, err = ForIssue(ctx, issue)
	require.NoError(t, err)
	require.NotNil(t, v)
	assert.Equal(t, doer.ID, v.Doer.ID)
	assert.Equal(t, []string{"slithub.approval.reason_approvals", "slithub.approval.reason_changes_requested"}, v.Reasons)

	_, err = db.GetEngine(ctx).Table("slithub_merge_override").Where("issue_id = ?", issue.ID).Update(map[string]any{"doer_id": 0})
	require.NoError(t, err)
	v, err = ForIssue(ctx, issue)
	require.NoError(t, err)
	assert.True(t, v.Doer.IsGhost(), "an erased merger shows as the ghost user")
}

func TestPageActions(t *testing.T) {
	issue, pr := prepare(t)
	ctx := t.Context()
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	poster := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	pb := &git_model.ProtectedBranch{RepoID: issue.RepoID, RequiredApprovals: 1}

	a, err := PageActions(ctx, doer, issue, pb, "abc")
	require.NoError(t, err)
	assert.Equal(t, &Actions{Approve: true, HeadCommitID: "abc"}, a, "below the minimum: Approve")

	nobody, err := PageActions(ctx, nil, issue, pb, "abc")
	require.NoError(t, err)
	assert.Nil(t, nobody)
	nobody, err = PageActions(ctx, doer, issue, pb, "")
	require.NoError(t, err)
	assert.Nil(t, nobody, "no head commit")

	other := review(t, issue, 5, issues_model.ReviewTypeApprove, true, false)
	a, err = PageActions(ctx, doer, issue, pb, "abc")
	require.NoError(t, err)
	assert.True(t, a.Approve && a.ApproveAdditionally && !a.Revoke, "met minimum: Approve additionally")

	h := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	a, err = PageActions(ctx, h, issue, pb, "abc")
	require.NoError(t, err)
	assert.True(t, a.Revoke && !a.Approve, "the holder: Revoke only")

	other.Stale = true
	_, err = db.GetEngine(ctx).ID(other.ID).Cols("stale").Update(other)
	require.NoError(t, err)
	a, err = PageActions(ctx, h, issue, pb, "abc")
	require.NoError(t, err)
	assert.True(t, a.Revoke && a.Approve, "a stale holder: Approve and Revoke")

	a, err = PageActions(ctx, poster, issue, pb, "abc")
	require.NoError(t, err)
	assert.False(t, a.Approve || a.Revoke, "a prevented author gets none")
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: issue.RepoID, Key: registry.KeyApprovalsPreventAuthor, Value: false}})
	a, err = PageActions(ctx, poster, issue, pb, "abc")
	require.NoError(t, err)
	assert.True(t, a.Approve, "an allowed author may approve")

	pr.HasMerged = true
	merged, err := PageActions(ctx, doer, issue, pb, "abc")
	require.NoError(t, err)
	assert.Nil(t, merged)
	pr.HasMerged = false
	issue.IsClosed = true
	closed, err := PageActions(ctx, doer, issue, pb, "abc")
	require.NoError(t, err)
	assert.Nil(t, closed)

	box, err := ReviewBox(ctx, h, issue)
	require.NoError(t, err)
	assert.True(t, box.AuthorMayApprove)
	assert.False(t, box.HasApproval, "closed: no revoke button")
	issue.IsClosed = false
	box, err = ReviewBox(ctx, h, issue)
	require.NoError(t, err)
	assert.True(t, box.HasApproval)
	registry.Replace(nil)
	box, err = ReviewBox(ctx, doer, issue)
	require.NoError(t, err)
	assert.False(t, box.AuthorMayApprove)
	assert.False(t, box.HasApproval)
}

func TestRevoke(t *testing.T) {
	issue, pr := prepare(t)
	ctx := t.Context()
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	older := review(t, issue, 5, issues_model.ReviewTypeApprove, true, false)
	newest := review(t, issue, 5, issues_model.ReviewTypeApprove, true, false)
	another := review(t, issue, 2, issues_model.ReviewTypeApprove, true, false)

	assert.ErrorIs(t, Revoke(ctx, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8}), issue), ErrNoApproval)

	require.NoError(t, Revoke(ctx, doer, issue))
	for id, want := range map[int64]bool{older.ID: true, newest.ID: true, another.ID: false} {
		r := unittest.AssertExistsAndLoadBean(t, &issues_model.Review{ID: id})
		assert.Equal(t, want, r.Dismissed, "review %d", id)
	}
	unittest.AssertExistsAndLoadBean(t, &issues_model.Comment{ReviewID: newest.ID, Type: issues_model.CommentTypeDismissReview, Content: RevokeMessage})
	assert.ErrorIs(t, Revoke(ctx, doer, issue), ErrNoApproval, "nothing left to revoke")

	again := review(t, issue, 5, issues_model.ReviewTypeApprove, true, false)
	pr.HasMerged = true
	err := Revoke(ctx, doer, issue)
	assert.True(t, pull_service.IsErrDismissRequestOnClosedPR(err), "a merged change request is refused, unwrapped")
	assert.False(t, unittest.AssertExistsAndLoadBean(t, &issues_model.Review{ID: again.ID}).Dismissed)
}

func TestRevokeWithReview(t *testing.T) {
	issue, pr := prepare(t)
	ctx := t.Context()
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	approved := review(t, issue, 5, issues_model.ReviewTypeApprove, true, false)

	assert.ErrorIs(t, RevokeWithReview(ctx, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8}), nil, issue, "text", "abc", nil), ErrNoApproval)
	n := unittest.GetCount(t, &issues_model.Review{})
	require.NoError(t, RevokeWithReview(ctx, doer, nil, issue, "my summary", "abc", nil))
	assert.EqualValues(t, n+1, unittest.GetCount(t, &issues_model.Review{}), "the text is kept as a Comment review")
	unittest.AssertExistsAndLoadBean(t, &issues_model.Review{ReviewerID: 5, IssueID: issue.ID, Type: issues_model.ReviewTypeComment, Content: "my summary"})
	assert.True(t, unittest.AssertExistsAndLoadBean(t, &issues_model.Review{ID: approved.ID}).Dismissed)

	review(t, issue, 5, issues_model.ReviewTypeApprove, true, false)
	n = unittest.GetCount(t, &issues_model.Review{})
	require.NoError(t, RevokeWithReview(ctx, doer, nil, issue, "  ", "abc", nil))
	assert.EqualValues(t, n, unittest.GetCount(t, &issues_model.Review{}), "no text and no pending review: only the revoke")

	review(t, issue, 5, issues_model.ReviewTypeApprove, true, false)
	pr.HasMerged = true
	n = unittest.GetCount(t, &issues_model.Review{})
	err := RevokeWithReview(ctx, doer, nil, issue, "late text", "abc", nil)
	assert.True(t, pull_service.IsErrDismissRequestOnClosedPR(err))
	assert.EqualValues(t, n, unittest.GetCount(t, &issues_model.Review{}), "a refused revoke leaves no review behind")
}

func TestSaveSettings(t *testing.T) {
	_, _ = prepare(t)
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}) // organisation 3
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	on := url.Values{registry.KeyApprovalsPreventAuthor: {"on"}}

	changed, err := SaveSettings(ctx, admin, repo, on)
	require.NoError(t, err)
	assert.False(t, changed, "prevention is on already and keep is off: nothing differs")

	changed, err = SaveSettings(ctx, admin, repo, url.Values{registry.KeyApprovalsKeepOnPush: {"on"}})
	require.NoError(t, err)
	assert.True(t, changed)
	rows, err := SettingsView(ctx, repo)
	require.NoError(t, err)
	require.Len(t, rows, 3) // the thread block is the third row (W18-CR04b D6)
	assert.False(t, rows[0].On, "prevention unchecked")
	assert.True(t, rows[1].On, "keep checked")
	assert.False(t, approval_model.PreventAuthor(ctx, repo))

	// lock prevention on at the organisation
	orgScope := slithub_setting.ScopeOfOrg(org)
	_, err = slithub_setting.Set(ctx, admin, orgScope, registry.KeyApprovalsPreventAuthor, true)
	require.NoError(t, err)
	_, err = slithub_setting.Lock(ctx, admin, orgScope, registry.KeyApprovalsPreventAuthor)
	require.NoError(t, err)
	rows, err = SettingsView(ctx, repo)
	require.NoError(t, err)
	assert.True(t, rows[0].On)
	assert.True(t, rows[0].Disabled)
	assert.Equal(t, "org", rows[0].LockedBy)

	changed, err = SaveSettings(ctx, admin, repo, url.Values{registry.KeyApprovalsKeepOnPush: {"on"}})
	require.NoError(t, err)
	assert.False(t, changed, "a locked key that is not posted is skipped")
	_, err = SaveSettings(ctx, admin, repo, url.Values{registry.KeyApprovalsPreventAuthor: {""}, registry.KeyApprovalsKeepOnPush: {"on"}})
	assert.ErrorIs(t, err, util.ErrAlreadyExist, "a locked key that is posted with another value is refused")
}

// TestRecordAfterCancel (SEC-W18e, X18b Y-9): the override row and its audit event are written although the request
// context is already cancelled (a client that disconnected after the merge committed).
func TestRecordAfterCancel(t *testing.T) {
	issue, pr := prepare(t)
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	cctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.NoError(t, Record(cctx, doer, pr, []string{ReasonApprovals}))
	o, err := approval_model.GetMergeOverride(t.Context(), issue.ID)
	require.NoError(t, err)
	require.NotNil(t, o)
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(ActionMergeOverride)).Count(new(audit_model.Event))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
}

func TestUnmetApprovalRules(t *testing.T) { // W18-CR04b
	issue, pr := prepare(t)
	ctx := t.Context()
	protect(t, issue, &git_model.ProtectedBranch{})
	require.NoError(t, mergerule_model.InsertRule(ctx, &mergerule_model.Rule{RepoID: issue.RepoID, Name: "a", RequiredApprovals: 1}, []int64{2}, nil))
	got, err := Unmet(ctx, pr)
	require.NoError(t, err)
	assert.Equal(t, []string{ReasonApprovalRules}, got)

	review(t, issue, 5, issues_model.ReviewTypeReject, true, false) // official, and only the rule requires reviews
	got, err = Unmet(ctx, pr)
	require.NoError(t, err)
	assert.Equal(t, []string{ReasonApprovalRules, ReasonChangesRequested}, got)
}

func TestSettingsViewThreads(t *testing.T) { // W18-CR04b
	issue, _ := prepare(t)
	rows, err := SettingsView(t.Context(), issue.Repo)
	require.NoError(t, err)
	require.Len(t, rows, 3)
	assert.Equal(t, registry.KeyMergeThreadsResolved, rows[2].Key)
	assert.Equal(t, "slithub.approval.threads_resolved", rows[2].Label)
}
