// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repodeletion

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setDue(t *testing.T, repoID int64, due timeutil.TimeStamp) {
	_, err := db.GetEngine(t.Context()).Where("repo_id = ?", repoID).Cols("due_unix").Update(&slithub_repodeletion_model.RepoDeletion{DueUnix: due})
	require.NoError(t, err)
}

// TestDelete (BR-REPO-01-027): the first delete is the soft delete, a second delete by an owner purges, a repository
// admin allowed the first delete cannot purge.
func TestDelete(t *testing.T) {
	_, owner, other := prepare(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})

	purged, err := Delete(t.Context(), owner, repo, false)
	require.NoError(t, err)
	assert.False(t, purged)
	assert.True(t, pending(t, 3))

	// user4 (write on repo3, not an owner) may delete under repo_admins, but not purge
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyReposDeleteTransfer, Value: "repo_admins"}})
	purged, err = Delete(t.Context(), other, repo, true)
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.False(t, purged)
	assert.Contains(t, err.Error(), "rule owner")
	assert.True(t, pending(t, 3))
	unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})

	purged, err = Delete(t.Context(), owner, repo, true)
	require.NoError(t, err)
	assert.True(t, purged)
	unittest.AssertNotExistsBean(t, &repo_model.Repository{ID: 3})
	assert.False(t, pending(t, 3))
	assert.Contains(t, eventMetadata(t, ActionRepoPurge), `"trigger":"owner"`)
}

// TestRestoreAfterDue (BR-REPO-01-028 #3): from due_unix on only an owner learns the window passed (409); others get
// the plain not_pending 404 without a name (R6 of the platform rules); before it an owner restores.
func TestRestoreAfterDue(t *testing.T) {
	_, owner, other := prepare(t)
	softDelete(t, owner, 3)
	setDue(t, 3, timeutil.TimeStampNow()-10)

	_, err := Restore(t.Context(), owner, 3)
	require.ErrorIs(t, err, util.ErrAlreadyExist)
	assert.Contains(t, err.Error(), "rule retention_passed")
	assert.Contains(t, err.Error(), "org3/repo3")
	assert.True(t, pending(t, 3))

	_, err = Restore(t.Context(), other, 3)
	require.ErrorIs(t, err, util.ErrNotExist)
	assert.Contains(t, err.Error(), "rule not_pending")
	assert.NotContains(t, err.Error(), "repo3")
	assert.NotContains(t, err.Error(), "org3")
	assert.True(t, pending(t, 3))

	setDue(t, 3, timeutil.TimeStampNow()+86400)
	_, err = Restore(t.Context(), owner, 3)
	require.NoError(t, err)
	assert.False(t, pending(t, 3))
}

// TestRunDueDeleterLostAccess (R5): a due repository is restored when the deleter is gone or may no longer delete it,
// and purged when the deleter still may.
func TestRunDueDeleterLostAccess(t *testing.T) {
	_, owner, _ := prepare(t)
	softDelete(t, owner, 3)
	softDelete(t, owner, 1)
	// repo3: deleter 0 (account erased), repo1: control, the owner stays owner
	_, err := db.GetEngine(t.Context()).Where("repo_id = ?", 3).Cols("deleted_by", "due_unix").Update(&slithub_repodeletion_model.RepoDeletion{DeletedBy: 0, DueUnix: 1})
	require.NoError(t, err)
	setDue(t, 1, 1)

	require.NoError(t, RunDue(t.Context(), nil))
	assert.False(t, pending(t, 3))
	unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	assert.Contains(t, eventMetadata(t, ActionRepoRestore), `"trigger":"deleter_lost_access"`)
	unittest.AssertNotExistsBean(t, &repo_model.Repository{ID: 1})
	assert.Contains(t, eventMetadata(t, ActionRepoPurge), `"trigger":"retention"`)

	// the deleter lost the right to delete (user4 has write only): restored
	softDelete(t, owner, 3)
	_, err = db.GetEngine(t.Context()).Where("repo_id = ?", 3).Cols("deleted_by", "due_unix").Update(&slithub_repodeletion_model.RepoDeletion{DeletedBy: 4, DueUnix: 1})
	require.NoError(t, err)
	require.NoError(t, RunDue(t.Context(), nil))
	assert.False(t, pending(t, 3))
	unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
}

// TestDeleteChecksDangerZone (R5, H3): the service refuses a doer the danger zone is closed to, before anything is
// written; a repository admin by team (the danger zone's legacy rule) and an owner may.
func TestDeleteChecksDangerZone(t *testing.T) {
	_, owner, other := prepare(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})

	// user4 has write on repo3 through team1: no danger zone, whatever repos.delete_transfer says
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyReposDeleteTransfer, Value: "repo_admins"}})
	purged, err := Delete(t.Context(), other, repo, false)
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "rule danger_zone")
	assert.False(t, purged)
	assert.False(t, pending(t, 3), "no row was created")
	unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})

	// control: the owner deletes
	purged, err = Delete(t.Context(), owner, repo, false)
	require.NoError(t, err)
	assert.False(t, purged)
	assert.True(t, pending(t, 3))
}

// TestRestoreTakesTheRowOnce (H1, in-slice part): a restore whose row is already gone answers not_pending and records
// nothing, as the loser of a race with another restore or a purge.
func TestRestoreTakesTheRowOnce(t *testing.T) {
	_, owner, _ := prepare(t)
	repo := softDelete(t, owner, 3)
	d, has, err := slithub_repodeletion_model.Get(t.Context(), 3)
	require.NoError(t, err)
	require.True(t, has)

	require.NoError(t, restore(t.Context(), owner, repo, d, ""))
	assert.False(t, pending(t, 3))

	err = restore(t.Context(), owner, repo, d, "") // the stale row of the loser
	require.ErrorIs(t, err, util.ErrNotExist)
	assert.Contains(t, err.Error(), "rule not_pending")
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(ActionRepoRestore)).Count(new(audit_model.Event))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)

	_, err = Restore(t.Context(), owner, 3) // and the public entry point
	require.ErrorIs(t, err, util.ErrNotExist)
}

// TestRunDueDeleterAccount (D6, R5, 027-C15): a due repository whose deleter still owns it is purged, and is restored
// when the deleter's account is login-prohibited or inactive.
func TestRunDueDeleterAccount(t *testing.T) {
	_, owner, _ := prepare(t)
	due := func(repoID int64) {
		softDelete(t, owner, repoID)
		setDue(t, repoID, 1)
	}

	due(1) // control: user2 is an eligible owner
	require.NoError(t, RunDue(t.Context(), nil))
	unittest.AssertNotExistsBean(t, &repo_model.Repository{ID: 1})

	for _, c := range []struct {
		name  string
		col   string
		value user_model.User
	}{{"prohibit_login", "prohibit_login", user_model.User{ProhibitLogin: true}}, {"inactive", "is_active", user_model.User{IsActive: false}}} {
		due(3)
		_, err := db.GetEngine(t.Context()).ID(owner.ID).Cols(c.col).Update(&c.value)
		require.NoError(t, err, c.name)
		require.NoError(t, RunDue(t.Context(), nil), c.name)
		assert.False(t, pending(t, 3), c.name)
		unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
		assert.Contains(t, eventMetadata(t, ActionRepoRestore), `"trigger":"deleter_lost_access"`, c.name)
		_, err = db.GetEngine(t.Context()).ID(owner.ID).Cols("prohibit_login", "is_active").Update(&user_model.User{IsActive: true})
		require.NoError(t, err, c.name)
	}
}

// TestRunDueDeleteTransferPolicy (D6, L3): a repository admin by team deleted under repos.delete_transfer=repo_admins;
// after the policy went back to owners the due run restores it, while an owner's deletion under the same policy is
// purged.
func TestRunDueDeleteTransferPolicy(t *testing.T) {
	_, owner, other := prepare(t)
	_, err := db.GetEngine(t.Context()).ID(2).Cols("authorize").Update(&organization.Team{AccessMode: perm.AccessModeAdmin}) // team1 of org3: user4 is its admin on repo3
	require.NoError(t, err)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyReposDeleteTransfer, Value: "repo_admins"}})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	purged, err := Delete(t.Context(), other, repo, false)
	require.NoError(t, err)
	assert.False(t, purged)
	require.True(t, pending(t, 3))
	setDue(t, 3, 1)
	softDelete(t, owner, 5) // control: an owner deleter
	setDue(t, 5, 1)

	registry.Replace(nil) // owners again
	require.NoError(t, RunDue(t.Context(), nil))
	assert.False(t, pending(t, 3))
	unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	assert.Contains(t, eventMetadata(t, ActionRepoRestore), `"trigger":"deleter_lost_access"`)
	unittest.AssertNotExistsBean(t, &repo_model.Repository{ID: 5})
	assert.Contains(t, eventMetadata(t, ActionRepoPurge), `"trigger":"retention"`)
}

// TestDeletePurgeNeedsIntent (H2): a delete that did not ask for the permanent deletion never purges, also when the
// repository became pending after the request was assigned; the same call with purge intent purges.
func TestDeletePurgeNeedsIntent(t *testing.T) {
	_, owner, _ := prepare(t)
	repo := softDelete(t, owner, 3) // pending now, the handler saw it active

	purged, err := Delete(t.Context(), owner, repo, false)
	require.ErrorIs(t, err, util.ErrAlreadyExist)
	assert.False(t, purged)
	assert.True(t, pending(t, 3))
	unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})

	purged, err = Delete(t.Context(), owner, repo, true) // control
	require.NoError(t, err)
	assert.True(t, purged)
	unittest.AssertNotExistsBean(t, &repo_model.Repository{ID: 3})
}

// TestDeleteNilActor (H3): no actor is permission denied, not a panic, and nothing is written.
func TestDeleteNilActor(t *testing.T) {
	prepare(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	purged, err := Delete(t.Context(), nil, repo, false)
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.False(t, purged)
	assert.False(t, pending(t, 3))
}
