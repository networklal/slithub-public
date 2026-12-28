// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package grouptransfer

import (
	"context"
	"errors"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	secret_model "gitea.dev/models/secret"
	"gitea.dev/models/slithub/delegation"
	slithub_group_model "gitea.dev/models/slithub/group"
	"gitea.dev/models/slithub/grouprole"
	grouptransfer_model "gitea.dev/models/slithub/grouptransfer"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_group "gitea.dev/services/slithub/group"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T) (*user_model.User, *organization.Organization) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_group_model.Load(t.Context()))
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}), unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
}

func newTop(t *testing.T, owner *user_model.User, name string) *organization.Organization {
	org := &organization.Organization{Name: name}
	require.NoError(t, organization.CreateOrganization(t.Context(), org, owner))
	return org
}

func rule(t *testing.T, err error) string {
	var re *slithub_group.RuleError
	require.True(t, errors.As(err, &re), "%v", err)
	return re.Rule
}

func job(t *testing.T, id int64) *grouptransfer_model.Job {
	j, err := grouptransfer_model.Get(t.Context(), id)
	require.NoError(t, err)
	require.NotNil(t, j)
	return j
}

func TestRenameToSubgroupNameOnlyWithMarker(t *testing.T) {
	owner, _ := prepare(t)
	top := newTop(t, owner, "s44marker")
	assert.Error(t, user_service.RenameUser(t.Context(), top.AsUser(), grouptree.InternalName(top.ID), owner))
	require.NoError(t, RenameToSubgroupName(t.Context(), top.AsUser(), owner))
	assert.Equal(t, grouptree.InternalName(top.ID), top.Name)
	id, err := user_model.LookupUserRedirect(t.Context(), "s44marker")
	require.NoError(t, err)
	assert.Equal(t, top.ID, id)
}

func TestTransferToSubgroupRenames(t *testing.T) {
	owner, org3 := prepare(t)
	ctx := t.Context()
	top := newTop(t, owner, "s44down")
	require.NoError(t, db.Insert(ctx, &secret_model.Secret{OwnerID: top.ID, Name: "S44_ONE"}))
	require.NoError(t, delegation.SetConsent(ctx, 5, top.ID)) // user5 is a member of neither top nor org3
	require.NoError(t, delegation.SetConsent(ctx, 2, top.ID)) // user2 owns top

	j, err := RequestTransfer(ctx, owner, top, TransferOptions{NewParent: org3})
	require.NoError(t, err)
	assert.Equal(t, grouptransfer_model.StatusQueued, j.Status)
	_, err = RequestTransfer(ctx, owner, top, TransferOptions{NewParent: org3})
	assert.Equal(t, "transfer_pending", rule(t, err))

	require.NoError(t, RunDue(ctx))
	assert.Equal(t, grouptransfer_model.StatusDone, job(t, j.ID).Status)
	got := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: top.ID})
	assert.Equal(t, grouptree.InternalName(top.ID), got.Name)
	p, ok := grouptree.PathOf(top.ID)
	assert.True(t, ok)
	assert.Equal(t, "org3/s44down", p)
	unittest.AssertNotExistsBean(t, &secret_model.Secret{OwnerID: top.ID})
	ok, err = delegation.HasConsent(ctx, 5, top.ID)
	require.NoError(t, err)
	assert.False(t, ok)
	ok, err = delegation.HasConsent(ctx, 2, top.ID)
	require.NoError(t, err)
	assert.True(t, ok)
	id, err := user_model.LookupUserRedirect(ctx, "s44down")
	require.NoError(t, err)
	assert.Equal(t, top.ID, id)
}

func TestTransferToTopLevelRenames(t *testing.T) {
	owner, org3 := prepare(t)
	ctx := t.Context()
	sg, err := slithub_group.CreateSubgroup(ctx, owner, org3, slithub_group.CreateOptions{Segment: "seg"})
	require.NoError(t, err)
	j, err := RequestTransfer(ctx, owner, sg, TransferOptions{NewName: "s44up"})
	require.NoError(t, err)
	require.NoError(t, RunDue(ctx))
	got := job(t, j.ID)
	assert.Equal(t, grouptransfer_model.StatusDone, got.Status, got.Message)
	assert.Equal(t, 3, got.Step)
	assert.False(t, grouptree.IsSubgroup(sg.ID))
	assert.Equal(t, "s44up", unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: sg.ID}).Name)
	assert.Equal(t, "s44up", grouptree.OwnerName("org3/seg"))
	id, err := user_model.LookupUserRedirect(ctx, grouptree.InternalName(sg.ID))
	require.NoError(t, err)
	assert.Equal(t, sg.ID, id)
}

func TestTransferToTopLevelResumesAtStep3(t *testing.T) {
	owner, org3 := prepare(t)
	ctx := t.Context()
	sg, err := slithub_group.CreateSubgroup(ctx, owner, org3, slithub_group.CreateOptions{Segment: "seg3"})
	require.NoError(t, err)
	require.NoError(t, slithub_group_model.Detach(ctx, sg.ID)) // step 2 done earlier
	require.NoError(t, slithub_group_model.Load(ctx))
	j := &grouptransfer_model.Job{OrgID: sg.ID, DoerID: 2, OldParentID: 3, NewName: "org6", Status: grouptransfer_model.StatusQueued, Step: 2}
	require.NoError(t, grouptransfer_model.Insert(ctx, j))
	require.NoError(t, RunDue(ctx))
	assert.Equal(t, "taken", job(t, j.ID).Rule) // CheckResume checks only the top-level name

	_, err = db.GetEngine(ctx).ID(j.ID).Cols("new_name").Update(&grouptransfer_model.Job{NewName: "s44three"})
	require.NoError(t, err)
	_, err = Retry(ctx, owner, j.ID)
	require.NoError(t, err)
	require.NoError(t, RunDue(ctx))
	assert.Equal(t, grouptransfer_model.StatusDone, job(t, j.ID).Status)
	assert.Equal(t, "s44three", unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: sg.ID}).Name)
}

func TestFailedStepStoresFixedMessage(t *testing.T) {
	code, message := ruleOf(7, errors.New("pq: relation x"))
	assert.Equal(t, "step", code)
	assert.Equal(t, "transfer: rule step: the step failed, see the server log of job 7", message)
	assert.NotContains(t, message, "pq:")

	refusal := &slithub_group.RuleError{Kind: util.ErrAlreadyExist, Rule: "taken", Msg: "name: rule taken: test name is in use"}
	code, message = ruleOf(7, refusal)
	assert.Equal(t, refusal.Rule, code)
	assert.Equal(t, refusal.Msg, message)
}

func TestCancelLosesToClaim(t *testing.T) {
	owner, org3 := prepare(t)
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	countEvents := func(action audit_model.Action, orgID int64) int64 {
		t.Helper()
		scope := audit.ScopeFromUserID(ctx, orgID)
		n, err := db.GetEngine(ctx).Where("action = ? AND scope_type = ? AND scope_id = ?", string(action), scope.Type, scope.ID).
			Count(new(audit_model.Event))
		require.NoError(t, err)
		return n
	}

	assertStatusChanged := func(err error) {
		t.Helper()
		require.ErrorIs(t, err, util.ErrAlreadyExist)
		assert.Equal(t, "transfer_status", rule(t, err))
		assert.EqualError(t, err, "transfer: rule transfer_status: the transfer changed its status meanwhile; read it again")
	}

	claimed := &grouptransfer_model.Job{OrgID: org3.ID, DoerID: owner.ID, Status: grouptransfer_model.StatusQueued}
	require.NoError(t, grouptransfer_model.Insert(ctx, claimed))
	queuedSnapshot := job(t, claimed.ID)
	require.Equal(t, grouptransfer_model.StatusQueued, queuedSnapshot.Status)
	changed, err := grouptransfer_model.Claim(ctx, claimed.ID)
	require.NoError(t, err)
	require.True(t, changed)
	changed, err = grouptransfer_model.CancelIdle(ctx, claimed.ID)
	require.NoError(t, err)
	assert.False(t, changed)
	assert.Equal(t, grouptransfer_model.StatusRunning, job(t, claimed.ID).Status)

	_, err = Cancel(ctx, admin, claimed.ID)
	assert.ErrorIs(t, err, util.ErrAlreadyExist)
	assert.Equal(t, "transfer_status", rule(t, err))
	assert.Zero(t, countEvents(ActionGroupTransferCancel, org3.ID))

	// The snapshot still passes the service precheck after the persisted row has been claimed.
	err = db.WithTx(ctx, func(ctx context.Context) error {
		_, err := cancelJob(ctx, queuedSnapshot)
		return err
	})
	assertStatusChanged(err)
	assert.Zero(t, countEvents(ActionGroupTransferCancel, org3.ID))

	changed, err = grouptransfer_model.Requeue(ctx, claimed.ID, admin.ID)
	require.NoError(t, err)
	assert.False(t, changed)
	running := job(t, claimed.ID)
	assert.Equal(t, grouptransfer_model.StatusRunning, running.Status)
	assert.Equal(t, owner.ID, running.DoerID)

	failed := &grouptransfer_model.Job{OrgID: org3.ID, DoerID: owner.ID, Status: grouptransfer_model.StatusFailed}
	require.NoError(t, grouptransfer_model.Insert(ctx, failed))
	failedSnapshot := job(t, failed.ID)
	_, err = Retry(ctx, owner, failed.ID)
	require.NoError(t, err)
	changed, err = grouptransfer_model.Claim(ctx, failed.ID)
	require.NoError(t, err)
	require.True(t, changed)
	retries := countEvents(ActionGroupTransferRetry, org3.ID)
	assert.EqualValues(t, 1, retries)
	err = db.WithTx(ctx, func(ctx context.Context) error {
		_, err := retryJob(ctx, failedSnapshot, admin.ID)
		return err
	})
	assertStatusChanged(err)
	assert.Equal(t, retries, countEvents(ActionGroupTransferRetry, org3.ID))
	retried := job(t, failed.ID)
	assert.Equal(t, grouptransfer_model.StatusRunning, retried.Status)
	assert.Equal(t, owner.ID, retried.DoerID)

	top := newTop(t, owner, "s44cancelresumed")
	partial := &grouptransfer_model.Job{
		OrgID: top.ID, DoerID: owner.ID, Status: grouptransfer_model.StatusQueued, Step: 1,
	}
	require.NoError(t, grouptransfer_model.Insert(ctx, partial))
	cancelled, err := Cancel(ctx, admin, partial.ID)
	require.NoError(t, err)
	assert.Equal(t, grouptransfer_model.StatusCancelled, cancelled.Status)
	assert.Equal(t, 1, cancelled.Step)
	assert.EqualValues(t, 1, countEvents(ActionGroupTransferCancel, top.ID))
}

func TestTransferJobIsQueuedThenRun(t *testing.T) {
	owner, org3 := prepare(t)
	ctx := t.Context()
	top := newTop(t, owner, "s44queued")
	j, err := RequestTransfer(ctx, owner, top, TransferOptions{NewParent: org3})
	require.NoError(t, err)
	assert.Equal(t, grouptransfer_model.StatusQueued, j.Status)
	assert.Equal(t, grouptransfer_model.StatusQueued, job(t, j.ID).Status)
	assert.Equal(t, "s44queued", unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: top.ID}).Name)
	unittest.AssertNotExistsBean(t, &slithub_group_model.GroupTree{OrgID: top.ID}, unittest.OrderBy("org_id"))

	require.NoError(t, RunDue(ctx))
	assert.Equal(t, grouptransfer_model.StatusDone, job(t, j.ID).Status)
	row := unittest.AssertExistsAndLoadBean(t, &slithub_group_model.GroupTree{OrgID: top.ID}, unittest.OrderBy("org_id"))
	assert.Equal(t, org3.ID, row.ParentID)
	assert.Equal(t, grouptree.InternalName(top.ID), unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: top.ID}).Name)
}

func TestTransferJobMovesSubgroup(t *testing.T) {
	owner, org3 := prepare(t)
	ctx := t.Context()
	target := newTop(t, owner, "s44newparent")
	child, err := slithub_group.CreateSubgroup(ctx, owner, org3, slithub_group.CreateOptions{Segment: "s44child"})
	require.NoError(t, err)
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4}) // member of org3 only among these groups
	unittest.AssertNotExistsBean(t, &organization.OrgUser{OrgID: child.ID, UID: member.ID})
	inherited, err := grouprole.IsMember(ctx, member, child.ID)
	require.NoError(t, err)
	require.True(t, inherited)

	j, err := RequestTransfer(ctx, owner, child, TransferOptions{NewParent: target})
	require.NoError(t, err)
	require.NoError(t, RunDue(ctx))
	assert.Equal(t, grouptransfer_model.StatusDone, job(t, j.ID).Status)
	row := unittest.AssertExistsAndLoadBean(t, &slithub_group_model.GroupTree{OrgID: child.ID}, unittest.OrderBy("org_id"))
	assert.Equal(t, target.ID, row.ParentID)
	_, redirect := grouptree.Rewrite("/org3/s44child", "")
	require.NotNil(t, redirect)
	assert.Equal(t, setting.AppSubURL+"/s44newparent/s44child", redirect.Location)
	inherited, err = grouprole.IsMember(ctx, member, child.ID)
	require.NoError(t, err)
	assert.False(t, inherited)
}

func TestTransferStepsRunAgain(t *testing.T) {
	owner, org3 := prepare(t)
	ctx := t.Context()
	top := newTop(t, owner, "s44resume")
	require.NoError(t, RenameToSubgroupName(ctx, top.AsUser(), owner))
	unittest.AssertNotExistsBean(t, &slithub_group_model.GroupTree{OrgID: top.ID}, unittest.OrderBy("org_id"))
	j := &grouptransfer_model.Job{
		OrgID: top.ID, DoerID: owner.ID, NewParentID: org3.ID, NewName: "s44resume",
		OldPath: "s44resume", NewPath: "org3/s44resume", Status: grouptransfer_model.StatusQueued, Step: 1,
	}
	require.NoError(t, grouptransfer_model.Insert(ctx, j))

	require.NoError(t, RunDue(ctx))
	got := job(t, j.ID)
	assert.Equal(t, grouptransfer_model.StatusDone, got.Status)
	assert.Equal(t, 2, got.Step)
	row := unittest.AssertExistsAndLoadBean(t, &slithub_group_model.GroupTree{OrgID: top.ID}, unittest.OrderBy("org_id"))
	assert.Equal(t, org3.ID, row.ParentID)
	assert.Equal(t, "s44resume", row.Segment)
	assert.Equal(t, grouptree.InternalName(top.ID), unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: top.ID}).Name)
}

// retryCommittedTree models a failure after the committed step 2 of the done job j, such as the cache load or the final
// status: an administrator's retry only verifies the tree, and a changed destination fails without moving groupID again.
func retryCommittedTree(t *testing.T, j *grouptransfer_model.Job, groupID, other int64) {
	t.Helper()
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	transfers := func() int64 {
		n, err := db.GetEngine(ctx).Where("action = ?", string(ActionGroupTransfer)).Count(new(audit_model.Event))
		require.NoError(t, err)
		return n
	}
	type tree struct {
		row       slithub_group_model.GroupTree
		redirects int
		path      string
	}
	snapshot := func() tree {
		row := unittest.AssertExistsAndLoadBean(t, &slithub_group_model.GroupTree{OrgID: groupID}, unittest.OrderBy("org_id"))
		path, ok := grouptree.PathOf(groupID)
		require.True(t, ok)
		return tree{*row, unittest.GetCount(t, &slithub_group_model.GroupPathRedirect{}), path}
	}
	retry := func() *grouptransfer_model.Job {
		require.NoError(t, grouptransfer_model.Finish(ctx, j.ID, grouptransfer_model.StatusFailed, "step", "transfer: rule step: the step failed"))
		r, err := Retry(ctx, admin, j.ID)
		require.NoError(t, err)
		assert.Equal(t, admin.ID, r.DoerID)
		assert.Equal(t, stepTree, r.Step)
		require.NoError(t, RunDue(ctx))
		return job(t, j.ID)
	}

	done := job(t, j.ID)
	require.Equal(t, grouptransfer_model.StatusDone, done.Status, done.Message)
	require.Equal(t, stepTree, done.Step)
	require.EqualValues(t, 1, transfers())
	before := snapshot()

	got := retry()
	assert.Equal(t, grouptransfer_model.StatusDone, got.Status, got.Message)
	assert.Equal(t, stepTree, got.Step)
	assert.Empty(t, got.Rule)
	assert.Equal(t, before, snapshot())
	assert.EqualValues(t, 1, transfers(), "the retry records no second transfer")

	_, err := db.GetEngine(ctx).ID(j.ID).Cols("new_parent_id").Update(&grouptransfer_model.Job{NewParentID: other})
	require.NoError(t, err)
	got = retry()
	assert.Equal(t, grouptransfer_model.StatusFailed, got.Status)
	assert.Equal(t, "transfer_changed", got.Rule)
	assert.Equal(t, "transfer: rule transfer_changed: the group is no longer where this transfer placed it; nothing was moved again", got.Message)
	assert.Equal(t, before, snapshot())
	assert.EqualValues(t, 1, transfers())
	for _, n := range grouptree.Children(other) {
		assert.NotEqual(t, groupID, n.OrgID, "the group was not moved to the changed destination")
	}
}

func TestTransferRetryAfterCommittedSubgroup(t *testing.T) {
	owner, org3 := prepare(t)
	ctx := t.Context()
	top := newTop(t, owner, "x17nretrydown")
	other := newTop(t, owner, "x17nretryother")
	j, err := RequestTransfer(ctx, owner, top, TransferOptions{NewParent: org3})
	require.NoError(t, err)
	require.NoError(t, RunDue(ctx))
	retryCommittedTree(t, j, top.ID, other.ID)
}

func TestTransferRetryAfterCommittedParentChange(t *testing.T) {
	owner, org3 := prepare(t)
	ctx := t.Context()
	target := newTop(t, owner, "x17nretryparent")
	child, err := slithub_group.CreateSubgroup(ctx, owner, org3, slithub_group.CreateOptions{Segment: "x17nretrychild"})
	require.NoError(t, err)
	j, err := RequestTransfer(ctx, owner, child, TransferOptions{NewParent: target})
	require.NoError(t, err)
	require.NoError(t, RunDue(ctx))
	retryCommittedTree(t, j, child.ID, org3.ID) // the old parent: the group must not move back
}

func TestTransferRetryCancel(t *testing.T) {
	owner, org3 := prepare(t)
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	top := newTop(t, owner, "s44cancel")
	j, err := RequestTransfer(ctx, owner, top, TransferOptions{NewParent: org3})
	require.NoError(t, err)
	c, err := Cancel(ctx, admin, j.ID)
	require.NoError(t, err)
	assert.Equal(t, grouptransfer_model.StatusCancelled, c.Status)
	_, err = Retry(ctx, admin, j.ID)
	assert.Equal(t, "transfer_status", rule(t, err))
	_, err = Cancel(ctx, admin, 999999)
	assert.ErrorIs(t, err, util.ErrNotExist)

	partial := &grouptransfer_model.Job{OrgID: top.ID, DoerID: 2, NewParentID: 3, NewName: "s44cancel", Status: grouptransfer_model.StatusFailed, Step: 1}
	require.NoError(t, grouptransfer_model.Insert(ctx, partial))
	_, err = Cancel(ctx, admin, partial.ID)
	assert.Equal(t, "transfer_partial", rule(t, err))
	r, err := Retry(ctx, admin, partial.ID)
	require.NoError(t, err)
	assert.Equal(t, grouptransfer_model.StatusQueued, r.Status)
	assert.Equal(t, admin.ID, r.DoerID)
	assert.Equal(t, 1, r.Step)
}

func TestTransferStaleRunningFails(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	j := &grouptransfer_model.Job{OrgID: 3, DoerID: 2, NewName: "x", Status: grouptransfer_model.StatusRunning, StartedUnix: 1}
	require.NoError(t, grouptransfer_model.Insert(ctx, j))
	require.NoError(t, RunDue(ctx))
	got := job(t, j.ID)
	assert.Equal(t, grouptransfer_model.StatusFailed, got.Status)
	assert.Equal(t, "stale", got.Rule)
}

func TestTransferSubtreeReadsDatabase(t *testing.T) {
	owner, org3 := prepare(t)
	ctx := t.Context()
	top := newTop(t, owner, "x17csub")
	const hidden = int64(9001) // a subgroup row written after the last Load, so only the database knows it
	require.NoError(t, db.Insert(ctx, &slithub_group_model.GroupTree{OrgID: hidden, ParentID: top.ID, Segment: "x17chidden", Depth: 1}))
	require.NoError(t, db.Insert(ctx, &secret_model.Secret{OwnerID: hidden, Name: "X17C_HIDDEN"}))

	j, err := RequestTransfer(ctx, owner, top, TransferOptions{NewParent: org3})
	require.NoError(t, err)
	require.NoError(t, RunDue(ctx))
	assert.Equal(t, grouptransfer_model.StatusDone, job(t, j.ID).Status)
	unittest.AssertNotExistsBean(t, &secret_model.Secret{OwnerID: hidden})
}

func TestTransferCleanupUsesLockedSubtree(t *testing.T) {
	owner, org3 := prepare(t)
	ctx := t.Context()
	top := newTop(t, owner, "x17clocked")
	j := &grouptransfer_model.Job{
		OrgID: top.ID, DoerID: owner.ID, NewParentID: org3.ID, NewName: "x17clocked",
		OldPath: "x17clocked", NewPath: "org3/x17clocked", Status: grouptransfer_model.StatusRunning,
	}
	require.NoError(t, grouptransfer_model.Insert(ctx, j))

	addDescendant := func(orgID int64, segment string) func(ctx context.Context) error { // a row only the transaction holds
		return func(ctx context.Context) error {
			if err := slithub_group_model.Insert(ctx, &slithub_group_model.GroupTree{OrgID: orgID, ParentID: top.ID, Segment: segment, Depth: 1}); err != nil {
				return err
			}
			return db.Insert(ctx, &secret_model.Secret{OwnerID: orgID, Name: "X17C_LOCKED"})
		}
	}
	const added = int64(9002)
	require.NoError(t, treeChange(ctx, owner, top, j, "x17clocked", "org3/x17clocked", org3.ID, addDescendant(added, "x17cadded")))
	unittest.AssertNotExistsBean(t, &secret_model.Secret{OwnerID: added})

	const gone = int64(9003)
	err := treeChange(ctx, owner, top, j, "x17clocked", "org3/x17clocked", 987654, addDescendant(gone, "x17cgone"))
	assert.True(t, user_model.IsErrUserNotExist(err), "the missing parent is the cause")
	unittest.AssertNotExistsBean(t, &slithub_group_model.GroupTree{OrgID: gone}, unittest.OrderBy("org_id"))
	unittest.AssertNotExistsBean(t, &secret_model.Secret{OwnerID: gone})
}
