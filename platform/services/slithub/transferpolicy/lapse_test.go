// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package transferpolicy

import (
	"context"
	"errors"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	repo_service "gitea.dev/services/repository"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func lapseEvents(t *testing.T) []*audit_model.Event {
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(ActionRepoTransferLapse)).Find(&es))
	return es
}

func age(t *testing.T, repoID int64, secs int64) {
	_, err := db.GetEngine(t.Context()).Where("repo_id = ?", repoID).Cols("created_unix").NoAutoTime().
		Update(&repo_model.RepoTransfer{CreatedUnix: timeutil.TimeStampNow() - timeutil.TimeStamp(secs)})
	require.NoError(t, err)
}

// TestLapseDue (BR-REPO-01-020 #3): the sweep ends transfers past the window with the lapse record in the same
// transaction. Fixtures: user2 owns repo1, repo2 and repo4 is user5's; user5 is the recipient.
func TestLapseDue(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	ctx := t.Context()
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}))
	_, err := db.GetEngine(ctx).Where("1=1").Delete(new(repo_model.RepoTransfer)) // the fixture rows are not ours
	require.NoError(t, err)
	sender := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	recipient := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	start := func(id int64) *repo_model.Repository {
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})
		require.NoError(t, repo.LoadOwner(ctx))
		require.NoError(t, repo_service.StartRepositoryTransfer(ctx, sender, recipient, repo, nil))
		return repo
	}
	old, fresh := start(2), start(1)
	age(t, old.ID, 2*86400)

	// a failing record rolls the cancellation back
	real := recordLapse
	recordLapse = func(context.Context, *user_model.User, audit_model.Action, audit_model.EntityRef, any, any) error {
		return errors.New("forced record failure")
	}
	require.Error(t, LapseDue(ctx))
	recordLapse = real
	unittest.AssertExistsAndLoadBean(t, &repo_model.RepoTransfer{RepoID: old.ID})
	assert.Equal(t, repo_model.RepositoryPendingTransfer, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: old.ID}).Status)
	unittest.AssertExistsAndLoadBean(t, &repo_model.Collaboration{RepoID: old.ID, UserID: recipient.ID})

	require.NoError(t, LapseDue(ctx))
	unittest.AssertNotExistsBean(t, &repo_model.RepoTransfer{RepoID: old.ID})
	assert.Equal(t, repo_model.RepositoryReady, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: old.ID}).Status)
	unittest.AssertNotExistsBean(t, &repo_model.Collaboration{RepoID: old.ID, UserID: recipient.ID})
	unittest.AssertExistsAndLoadBean(t, &repo_model.RepoTransfer{RepoID: fresh.ID}) // fresh one kept
	es := lapseEvents(t)
	require.Len(t, es, 1)
	assert.Equal(t, user_model.GhostUserID, es[0].ActorID)

	// the initiator is gone: still cancelled
	repo := start(2)
	_, err = db.GetEngine(ctx).Where("repo_id = ?", repo.ID).Cols("doer_id").Update(&repo_model.RepoTransfer{DoerID: 99999})
	require.NoError(t, err)
	age(t, repo.ID, 2*86400)
	require.NoError(t, LapseDue(ctx))
	unittest.AssertNotExistsBean(t, &repo_model.RepoTransfer{RepoID: repo.ID})
	assert.Len(t, lapseEvents(t), 2)

	// a row another operation already claimed: no event, no error
	gone := &repo_model.RepoTransfer{ID: 987654, RepoID: old.ID, DoerID: sender.ID, RecipientID: recipient.ID}
	require.NoError(t, lapse(ctx, gone))
	assert.Len(t, lapseEvents(t), 2)
}
