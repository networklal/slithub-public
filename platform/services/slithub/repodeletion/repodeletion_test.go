// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repodeletion

import (
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	repo_service "gitea.dev/services/repository"
	slithub_credential "gitea.dev/services/slithub/credential"
	slithub_token "gitea.dev/services/slithub/token"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtures: user1 site administrator, user2 owner of org3 and of user2/repo1, user4 not an owner; repo3 is org3/repo3.
func prepare(t *testing.T) (admin, owner, other *user_model.User) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	t.Cleanup(func() { registry.Replace(nil) })
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1}),
		unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}),
		unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
}

func softDelete(t *testing.T, doer *user_model.User, repoID int64) *repo_model.Repository {
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repoID})
	require.NoError(t, repo_service.DeleteRepository(t.Context(), doer, repo, true))
	assert.True(t, pending(t, repoID))
	return repo
}

func pending(t *testing.T, repoID int64) bool {
	ok, err := slithub_repodeletion_model.IsPending(t.Context(), repoID)
	require.NoError(t, err)
	return ok
}

func eventMetadata(t *testing.T, action audit_model.Action) string {
	e := &audit_model.Event{}
	has, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Desc("id").Get(e)
	require.NoError(t, err)
	require.True(t, has, action)
	return e.Metadata
}

func TestRestore(t *testing.T) {
	_, owner, other := prepare(t)
	softDelete(t, owner, 3)

	_, err := Restore(t.Context(), other, 3)
	require.ErrorIs(t, err, util.ErrNotExist)
	assert.True(t, pending(t, 3))

	repo, err := Restore(t.Context(), owner, 3)
	require.NoError(t, err)
	assert.Equal(t, "repo3", repo.Name)
	assert.False(t, pending(t, 3))
	assert.Contains(t, eventMetadata(t, ActionRepoRestore), "active")
	_, err = repo_model.GetRepositoryByName(t.Context(), 3, "repo3")
	require.NoError(t, err)

	_, err = Restore(t.Context(), owner, 3)
	require.ErrorIs(t, err, util.ErrNotExist)
	assert.Contains(t, err.Error(), "rule not_pending")
}

func TestPermanentDelete(t *testing.T) {
	admin, owner, _ := prepare(t)
	softDelete(t, owner, 1)

	err := PermanentDelete(t.Context(), owner, 1)
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})

	require.NoError(t, PermanentDelete(t.Context(), admin, 1))
	unittest.AssertNotExistsBean(t, &repo_model.Repository{ID: 1})
	assert.False(t, pending(t, 1))
	md := eventMetadata(t, ActionRepoPurge)
	assert.Contains(t, md, `"trigger":"admin"`)
	assert.Contains(t, md, "user2/repo1")

	err = PermanentDelete(t.Context(), admin, 1)
	require.ErrorIs(t, err, util.ErrNotExist)
}

func TestRunDue(t *testing.T) {
	_, owner, _ := prepare(t)
	softDelete(t, owner, 1)
	softDelete(t, owner, 3)
	// age repo1 only; add a row of a missing repository
	_, err := db.GetEngine(t.Context()).Where("repo_id = ?", 1).Cols("due_unix").Update(&slithub_repodeletion_model.RepoDeletion{DueUnix: 1})
	require.NoError(t, err)
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 99999, DueUnix: 1}))

	require.NoError(t, RunDue(t.Context(), nil))
	unittest.AssertNotExistsBean(t, &repo_model.Repository{ID: 1})
	assert.False(t, pending(t, 1))
	assert.False(t, pending(t, 99999))
	assert.True(t, pending(t, 3))
	md := eventMetadata(t, ActionRepoPurge)
	assert.Contains(t, md, `"trigger":"retention"`)
	e := &audit_model.Event{}
	_, err = db.GetEngine(t.Context()).Where("action = ?", string(ActionRepoPurge)).Desc("id").Get(e)
	require.NoError(t, err)
	assert.Equal(t, user_model.GhostUserID, e.ActorID)

	// the purged name is free again
	exist, err := repo_model.IsRepositoryModelExist(t.Context(), owner, "repo1")
	require.NoError(t, err)
	assert.False(t, exist)
}

func countEvents(t *testing.T, action audit_model.Action) int64 {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

// TestRunDueDropsMissingRepository: a pending row of a missing repository is dropped with repo_deletion_drop.
func TestRunDueDropsMissingRepository(t *testing.T) {
	prepare(t)
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 99998, DueUnix: 1}))
	require.NoError(t, RunDue(t.Context(), nil))
	assert.False(t, pending(t, 99998))
	assert.EqualValues(t, 1, countEvents(t, ActionRepoDeletionDrop))
}

// TestPermanentDeleteDropsMissingRepository: an administrator's purge of a missing repository drops its row.
func TestPermanentDeleteDropsMissingRepository(t *testing.T) {
	admin, _, _ := prepare(t)
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 99997, DueUnix: 99}))
	require.NoError(t, PermanentDelete(t.Context(), admin, 99997))
	_, has, err := slithub_repodeletion_model.Get(t.Context(), 99997)
	require.NoError(t, err)
	assert.False(t, has)
	assert.EqualValues(t, 1, countEvents(t, ActionRepoDeletionDrop))
	assert.Contains(t, eventMetadata(t, ActionRepoDeletionDrop), `"trigger":"admin"`)
}

// TestPermanentDeleteThenNameReuse: BR-ORG-03-005 #6 after a permanent deletion the repository cannot be restored
// and its name can be reused.
func TestPermanentDeleteThenNameReuse(t *testing.T) {
	admin, owner, _ := prepare(t)
	softDelete(t, owner, 1)
	require.NoError(t, PermanentDelete(t.Context(), admin, 1))
	_, err := Restore(t.Context(), owner, 1)
	require.ErrorIs(t, err, util.ErrNotExist)
	_, err = repo_service.CreateRepositoryDirectly(t.Context(), owner, owner, repo_service.CreateRepoOptions{Name: "repo1"}, true)
	require.NoError(t, err)
}

// TestRunDuePurgesAfterRetention: BR-ORG-03-005 #7 with the retention set to 7 days a project deleted 8 days ago
// is purged.
func TestRunDuePurgesAfterRetention(t *testing.T) {
	_, owner, _ := prepare(t)
	// owner scope: org3 owns repo3 (restored by prepare's cleanup, A-88)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyReposDeletionRetentionDays, Value: int64(7)}})
	softDelete(t, owner, 3)
	deleted := time.Now().Add(-8 * 24 * time.Hour)
	_, err := db.GetEngine(t.Context()).Where("repo_id = ?", 3).Cols("deleted_unix", "due_unix").Update(&slithub_repodeletion_model.RepoDeletion{
		DeletedUnix: timeutil.TimeStamp(deleted.Unix()), DueUnix: timeutil.TimeStamp(deleted.Add(7 * 24 * time.Hour).Unix()),
	})
	require.NoError(t, err)
	require.NoError(t, RunDue(t.Context(), nil))
	unittest.AssertNotExistsBean(t, &repo_model.Repository{ID: 3})
}

// TestPermanentDeleteRevokesProjectTokens (X11-33): purging a repository revokes the tokens of its project bots.
func TestPermanentDeleteRevokesProjectTokens(t *testing.T) {
	admin, owner, _ := prepare(t)
	t.Cleanup(test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.org"))
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	in30 := time.Now().Add(30 * 24 * time.Hour)
	res, err := slithub_credential.CreateResourceToken(ctx, owner, slithub_token.ResourceTokenOptions{Kind: tokenscope.KindProject, Repo: repo, Name: "x11b-proj", Role: tokenscope.RoleReporter, ExpiresAt: &in30})
	require.NoError(t, err)
	softDelete(t, owner, 1)

	require.NoError(t, PermanentDelete(ctx, admin, 1))
	rec, err := slithub_credential_model.GetTokenRecord(ctx, res.Token.ID)
	require.NoError(t, err)
	assert.Positive(t, rec.RevokedUnix)
	bot := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: res.Bot.ID})
	assert.False(t, bot.IsActive)
	assert.True(t, bot.ProhibitLogin)
	row, err := tokenscope.GetResourceToken(ctx, bot.ID)
	require.NoError(t, err)
	assert.Nil(t, row)
	n, err := db.GetEngine(ctx).Where("action = ?", string(slithub_token.ActionResourceTokenDrop)).Count(new(audit_model.Event))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
}
