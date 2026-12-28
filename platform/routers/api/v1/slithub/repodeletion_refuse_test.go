// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"context"
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRefuseRestoreTargetEndsRefusals (H12): a first lookup that finds no pending row, or a pending repository the
// caller does not own, ends with the concealed 404 inside the check, so the restore never reads the target a second
// time without the checks; the pending row stays. Control: an owner of a pending repository is not stopped.
func TestRefuseRestoreTargetEndsRefusals(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 3, DeletedBy: 2, DeletedUnix: timeutil.TimeStampNow(), DueUnix: timeutil.TimeStampNow() + 86400}))
	refuse := func(doer *user_model.User, id int64) (bool, int) {
		ctx, resp := contexttest.MockAPIContext(t, "POST /api/v1/repo_deletions/restore")
		ctx.Doer = doer
		d, stop := refuseRestoreTarget(ctx, id)
		assert.Equal(t, stop, d == nil) // the guard hands the checked row on, and only when it did not refuse
		return stop, resp.Code
	}
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	stranger := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})

	stop, code := refuse(owner, 1) // repository 1 is not pending
	assert.True(t, stop)
	assert.Equal(t, http.StatusNotFound, code)
	stop, code = refuse(stranger, 3) // pending, not owned
	assert.True(t, stop)
	assert.Equal(t, http.StatusNotFound, code)
	pending, err := slithub_repodeletion_model.IsPending(t.Context(), 3)
	require.NoError(t, err)
	assert.True(t, pending)

	stop, code = refuse(owner, 3) // control
	assert.False(t, stop)
	assert.Equal(t, http.StatusOK, code)
}

// TestRefuseRestoreTargetConcealedBody (row 958): a stranger restoring by ID an existing pending repository and any
// caller restoring a non-existent ID both get 404 whose body carries rule not_pending and the numeric ID, never the
// repository name (contract W18-REPO01a, R6).
func TestRefuseRestoreTargetConcealedBody(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 3, DeletedBy: 2, DeletedUnix: timeutil.TimeStampNow(), DueUnix: timeutil.TimeStampNow() + 86400}))
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	stranger := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	for id, want := range map[int64]string{3: "repository 3 is not pending deletion", 99999: "repository 99999 is not pending deletion"} {
		ctx, resp := contexttest.MockAPIContext(t, "POST /api/v1/repo_deletions/restore")
		ctx.Doer = stranger
		_, stop := refuseRestoreTarget(ctx, id)
		assert.True(t, stop)
		assert.Equal(t, http.StatusNotFound, resp.Code)
		body := resp.Body.String()
		assert.Contains(t, body, "rule not_pending")
		assert.Contains(t, body, want)
		assert.NotContains(t, body, repo.Name)
	}
}

// TestRestoreByIDTwoFactorOverdue (BR-REPO-01-028, SEC-W18s, X18b Y-5): with the instance two-factor requirement on and no
// grace, an owner without a second factor is refused with the concealed 404 and the row stays; once enrolled the owner
// restores. A group owner of an organisation that requires two-factor is not refused by the new check (parity with the
// by-name path, where OrgTwoFactorAccess exempts group owners).
func TestRestoreByIDTwoFactorOverdue(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	row := &slithub_repodeletion_model.RepoDeletion{RepoID: 3, DeletedBy: 2, DeletedUnix: timeutil.TimeStampNow(), DueUnix: timeutil.TimeStampNow() + 86400}
	require.NoError(t, slithub_repodeletion_model.Insert(ctx, row))
	t.Cleanup(func() { _ = slithub_repodeletion_model.Delete(context.Background(), 3) })
	t.Cleanup(func() { registry.Replace(nil) })
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}) // owner of organisation 3, which owns repository 3
	refuse := func() (bool, int, string) {
		c, resp := contexttest.MockAPIContext(t, "POST /api/v1/repo_deletions/restore")
		c.Doer = owner
		_, stop := refuseRestoreTarget(c, 3)
		return stop, resp.Code, resp.Body.String()
	}

	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorRequired, Value: registry.TwofactorAll},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorGraceHours, Value: int64(0)},
	})
	// (i) no second factor
	stop, code, body := refuse()
	assert.True(t, stop)
	assert.Equal(t, http.StatusNotFound, code)
	assert.Contains(t, body, "rule not_pending")
	assert.Contains(t, body, "repository 3 is not pending deletion")
	pending, err := slithub_repodeletion_model.IsPending(ctx, 3)
	require.NoError(t, err)
	assert.True(t, pending, "the row stays")

	// (ii) control: enrolled
	tf := &auth_model.TwoFactor{UID: owner.ID}
	require.NoError(t, db.Insert(ctx, tf))
	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Where("uid = ?", owner.ID).Delete(new(auth_model.TwoFactor))
	})
	stop, code, _ = refuse()
	assert.False(t, stop)
	assert.Equal(t, http.StatusOK, code)
	_, err = db.GetEngine(ctx).Where("uid = ?", owner.ID).Delete(new(auth_model.TwoFactor))
	require.NoError(t, err)

	// (iii) instance rule off, organisation rule on, group owner without a second factor
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyAuthOrgTwofactorRequired, Value: true}})
	stop, code, _ = refuse()
	assert.False(t, stop)
	assert.Equal(t, http.StatusOK, code)
}
