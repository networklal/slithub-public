// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository

import (
	"context"
	"errors"
	"testing"

	activities_model "gitea.dev/models/activities"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slithubAllowAccept is the destination policy of the upstream tests: it lets every recipient pass.
func slithubAllowAccept(context.Context, *user_model.User) error { return nil }

// slithubRecorder records the recipients it is called with and answers err.
type slithubRecorder struct {
	seen []int64
	err  error
}

func (r *slithubRecorder) check(_ context.Context, recipient *user_model.User) error {
	r.seen = append(r.seen, recipient.ID)
	return r.err
}

var (
	errSlithubRefused  = errors.New("synthetic destination refusal")
	errSlithubReadFail = errors.New("synthetic destination read failure")
)

// Fixtures: repo_transfer 1 moves repository 3 (owner organisation 3) to user 1.
func slithubAssertNotMoved(t *testing.T, name string) {
	t.Helper()
	assert.EqualValues(t, 3, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}).OwnerID, "%s: owner", name)
	unittest.AssertExistsAndLoadBean(t, &repo_model.RepoTransfer{ID: 1})
}

// TestAcceptTransferPolicyRefuses: a refusal and a failed read of the destination policy both stop the accept before
// any write and come back unchanged; the policy saw the recipient of the pending transfer once.
func TestAcceptTransferPolicyRefuses(t *testing.T) {
	for _, want := range []error{errSlithubRefused, errSlithubReadFail} {
		name := want.Error()
		require.NoError(t, unittest.PrepareTestDatabase())
		doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
		rec := &slithubRecorder{err: want}
		err := AcceptTransferOwnership(t.Context(), repo, doer, rec.check)
		assert.ErrorIs(t, err, want, name)
		assert.Equal(t, []int64{1}, rec.seen, name)
		slithubAssertNotMoved(t, name)
	}
}

// TestAcceptTransferPolicyPermits: a passing policy lets the upstream transfer run to the recipient it was given.
func TestAcceptTransferPolicyPermits(t *testing.T) {
	registerNotifier()
	unittest.PrepareTestEnv(t)
	t.Cleanup(func() { unittest.PrepareTestEnv(t) }) // puts the moved repository directories back for the later tests
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	rec := &slithubRecorder{}
	require.NoError(t, AcceptTransferOwnership(t.Context(), repo, doer, rec.check))
	assert.Equal(t, []int64{1}, rec.seen)
	assert.EqualValues(t, 1, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}).OwnerID)
	unittest.AssertNotExistsBean(t, &repo_model.RepoTransfer{ID: 1})
}

// TestAcceptTransferKeepsUpstreamAnswers: no pending transfer and a doer who may not accept keep their upstream
// errors, and the policy is not consulted; a missing policy refuses instead of passing.
func TestAcceptTransferKeepsUpstreamAnswers(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())

	rec := &slithubRecorder{}
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	noTransfer := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	err := AcceptTransferOwnership(t.Context(), noTransfer, doer, rec.check)
	assert.True(t, repo_model.IsErrNoPendingTransfer(err), "no pending transfer")

	other := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}) // not the recipient (user 1)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	err = AcceptTransferOwnership(t.Context(), repo, other, rec.check)
	assert.ErrorIs(t, err, util.ErrPermissionDenied, "a doer who may not accept")
	assert.Empty(t, rec.seen, "the policy is not consulted without a pending transfer the doer may accept")

	assert.ErrorIs(t, AcceptTransferOwnership(t.Context(), repo, doer, nil), errNoAcceptCheck, "no policy")
	slithubAssertNotMoved(t, "upstream answers")
}

// TestAcceptTransferChecksLockedRecipient: the policy sees the recipient of the transfer row read under the lock, not
// one read earlier. The pending transfer is read for user 1 (as a check before the lock would see it), then the row
// points to user 2; user 2 accepts and the policy, which refuses user 2 only, is called with user 2.
func TestAcceptTransferChecksLockedRecipient(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	before, err := repo_model.GetPendingRepositoryTransfer(t.Context(), repo)
	require.NoError(t, err)
	require.EqualValues(t, 1, before.RecipientID)

	_, err = db.GetEngine(t.Context()).ID(1).Cols("recipient_id").Update(&repo_model.RepoTransfer{RecipientID: 2})
	require.NoError(t, err)

	var seen []int64
	refuseUser2 := func(_ context.Context, recipient *user_model.User) error {
		seen = append(seen, recipient.ID)
		if recipient.ID == 2 {
			return errSlithubRefused
		}
		return nil
	}
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	assert.ErrorIs(t, AcceptTransferOwnership(t.Context(), repo, doer, refuseUser2), errSlithubRefused)
	assert.Equal(t, []int64{2}, seen)
	slithubAssertNotMoved(t, "locked recipient")
}

// slithubAssertNothingWritten: as slithubAssertNotMoved, and no repository row named repo3 under users 1 and 2, and
// the directory of org3/repo3 still in place.
func slithubAssertNothingWritten(t *testing.T, name string) {
	t.Helper()
	slithubAssertNotMoved(t, name)
	unittest.AssertNotExistsBean(t, &repo_model.Repository{OwnerID: 1, LowerName: "repo3"})
	unittest.AssertNotExistsBean(t, &repo_model.Repository{OwnerID: 2, LowerName: "repo3"})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	exist, err := git.IsRepositoryExist(t.Context(), repo)
	require.NoError(t, err)
	assert.True(t, exist, "%s: org3/repo3 directory", name)
}

// TestAcceptTransferRefusesChangedRecipientName (X17h 1a): the policy passes for recipient 1, then the name that the
// final write looks up resolves to another account (synthetic: the checked recipient now carries the name of user 2,
// as a rename between the check and the write would). The accept is refused before any claim, repository change or
// move.
func TestAcceptTransferRefusesChangedRecipientName(t *testing.T) {
	unittest.PrepareTestEnv(t)
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	var seen []int64
	passThenRename := func(_ context.Context, recipient *user_model.User) error {
		seen = append(seen, recipient.ID)
		recipient.Name = "user2"
		return nil
	}
	err := AcceptTransferOwnership(t.Context(), repo, doer, passThenRename)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Equal(t, []int64{1}, seen, "the policy passed for the locked recipient")
	slithubAssertNothingWritten(t, "accept")
}

// TestTransferOwnershipRefusesOtherID (X17h 1a): the final write of all three callers (accept and both direct starts)
// gets the checked ID; a name that resolves to a different ID, or no checked ID, is refused. The matching name keeps
// working (TestAcceptTransferPolicyPermits, TestTransferOwnership).
func TestTransferOwnershipRefusesOtherID(t *testing.T) {
	unittest.PrepareTestEnv(t)
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	assert.ErrorIs(t, transferOwnership(t.Context(), doer, 2, "user1", repo, nil, nil), util.ErrPermissionDenied, "name of user 1, checked ID 2")
	assert.ErrorIs(t, transferOwnership(t.Context(), doer, 0, "user1", repo, nil, nil), util.ErrPermissionDenied, "no checked ID")
	slithubAssertNothingWritten(t, "direct")
}

func transferCancelAuditCount(t *testing.T, repoID int64) int64 {
	t.Helper()
	count, err := db.GetEngine(t.Context()).
		Where("action = ? AND scope_type = ? AND scope_id = ?", audit_model.RepositoryTransferCancel, audit_model.ScopeRepository, repoID).
		Count(new(audit_model.Event))
	require.NoError(t, err)
	return count
}

func TestCancelAfterAcceptRefused(t *testing.T) {
	unittest.PrepareTestEnv(t)
	t.Cleanup(func() { unittest.PrepareTestEnv(t) })
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	registerNotifier()

	ctx := t.Context()
	recipient := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	source := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	original := *source
	stale, err := repo_model.GetPendingRepositoryTransfer(ctx, source)
	require.NoError(t, err)
	audits := transferCancelAuditCount(t, source.ID)
	notifications := func() int64 {
		t.Helper()
		count, err := db.GetEngine(ctx).
			Where("repo_id = ? AND op_type = ? AND act_user_id = ? AND user_id = ?", source.ID, activities_model.ActionTransferRepo, recipient.ID, recipient.ID).
			Count(new(activities_model.Action))
		require.NoError(t, err)
		return count
	}
	before := notifications()

	require.NoError(t, AcceptTransferOwnership(ctx, source, recipient, slithubAllowAccept))
	err = CancelRepositoryTransfer(ctx, stale, recipient)
	require.True(t, repo_model.IsErrNoPendingTransfer(err))
	err = AcceptTransferOwnership(ctx, &original, recipient, slithubAllowAccept)
	require.True(t, repo_model.IsErrNoPendingTransfer(err))
	err = RejectRepositoryTransfer(ctx, &original, recipient)
	require.True(t, repo_model.IsErrNoPendingTransfer(err))
	assert.Equal(t, audits, transferCancelAuditCount(t, source.ID))
	assert.Equal(t, before+1, notifications())

	moved := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: source.ID})
	assert.Equal(t, recipient.ID, moved.OwnerID)
	assert.Equal(t, repo_model.RepositoryReady, moved.Status)
	unittest.AssertNotExistsBean(t, &repo_model.RepoTransfer{RepoID: source.ID})
	exists, err := git.IsRepositoryExist(ctx, &original)
	require.NoError(t, err)
	assert.False(t, exists, "the repository stays at its new path")
	exists, err = git.IsRepositoryExist(ctx, moved)
	require.NoError(t, err)
	assert.True(t, exists)
}

func TestCancelStaleRowPreservesReplacement(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	ctx := t.Context()
	sender := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	recipient := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})
	require.NoError(t, repo.LoadOwner(ctx))
	require.NoError(t, StartRepositoryTransfer(ctx, sender, recipient, repo, nil))
	first, err := repo_model.GetPendingRepositoryTransfer(ctx, repo)
	require.NoError(t, err)
	require.True(t, first.RecipientAccessGranted)
	stale := *first
	audits := transferCancelAuditCount(t, repo.ID)
	require.NoError(t, CancelRepositoryTransfer(ctx, first, sender))
	assert.Equal(t, audits+1, transferCancelAuditCount(t, repo.ID))

	repo = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repo.ID})
	require.Equal(t, repo_model.RepositoryReady, repo.Status)
	require.NoError(t, repo.LoadOwner(ctx))
	require.NoError(t, StartRepositoryTransfer(ctx, sender, recipient, repo, nil))
	replacement, err := repo_model.GetPendingRepositoryTransfer(ctx, repo)
	require.NoError(t, err)
	require.NotEqual(t, stale.ID, replacement.ID)
	require.True(t, replacement.RecipientAccessGranted)

	err = CancelRepositoryTransfer(ctx, &stale, sender)
	require.True(t, repo_model.IsErrNoPendingTransfer(err))
	assert.Equal(t, audits+1, transferCancelAuditCount(t, repo.ID))
	current, err := repo_model.GetPendingRepositoryTransfer(ctx, repo)
	require.NoError(t, err)
	assert.Equal(t, replacement, current)
	after := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repo.ID})
	assert.Equal(t, sender.ID, after.OwnerID)
	assert.Equal(t, repo_model.RepositoryPendingTransfer, after.Status)
	collab := unittest.AssertExistsAndLoadBean(t, &repo_model.Collaboration{RepoID: repo.ID, UserID: recipient.ID})
	assert.Equal(t, perm.AccessModeRead, collab.Mode)
}

func TestAcceptClaimRollbackKeepsPendingRow(t *testing.T) {
	unittest.PrepareTestEnv(t)
	t.Cleanup(func() { unittest.PrepareTestEnv(t) })
	ctx := t.Context()
	recipient := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	originalOwnerID := repo.OwnerID
	repo.Status = repo_model.RepositoryPendingTransfer
	require.NoError(t, repo_model.UpdateRepositoryColsNoAutoTime(ctx, repo, "status"))
	pending, err := repo_model.GetPendingRepositoryTransfer(ctx, repo)
	require.NoError(t, err)
	conflict := &repo_model.Repository{OwnerID: recipient.ID, OwnerName: recipient.Name, Name: repo.Name, LowerName: repo.LowerName}
	require.NoError(t, db.Insert(ctx, conflict))

	err = AcceptTransferOwnership(ctx, repo, recipient, slithubAllowAccept)
	require.True(t, repo_model.IsErrRepoAlreadyExist(err), "destination collision after the claim")
	restored, err := repo_model.GetPendingRepositoryTransfer(ctx, repo)
	require.NoError(t, err)
	assert.Equal(t, pending, restored)
	after := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repo.ID})
	assert.Equal(t, originalOwnerID, after.OwnerID)
	assert.Equal(t, repo_model.RepositoryPendingTransfer, after.Status)
	exists, err := git.IsRepositoryExist(ctx, after)
	require.NoError(t, err)
	assert.True(t, exists)

	require.NoError(t, CancelRepositoryTransfer(ctx, restored, recipient))
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: after.OwnerID})
	err = transferOwnership(ctx, owner, recipient.ID, recipient.Name, after, nil, pending)
	require.True(t, repo_model.IsErrNoPendingTransfer(err), "the stale claim is refused before the destination collision")
	after = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repo.ID})
	assert.Equal(t, owner.ID, after.OwnerID)
	assert.Equal(t, repo_model.RepositoryReady, after.Status)
	unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: conflict.ID, OwnerID: recipient.ID})
	exists, err = git.IsRepositoryExist(ctx, after)
	require.NoError(t, err)
	assert.True(t, exists)
	exists, err = git.IsRepositoryExist(ctx, conflict)
	require.NoError(t, err)
	assert.False(t, exists, "no repository directory moved to the conflicting destination")
}
