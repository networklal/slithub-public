// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repopolicy

import (
	"slices"
	"strings"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/slithub/erasure"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtures: user1 site administrator, user2 owner of org3, user4 not an owner of org3; repo3 is org3/repo3,
// repo1 is user2/repo1.
func prepare(t *testing.T) (admin, owner, other *user_model.User, orgRepo, userRepo *repo_model.Repository) {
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
		unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4}),
		unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}),
		unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
}

func setOrg(orgID int64, key string, v any) {
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: orgID, Key: key, Value: v}})
}

func TestCheckVisibility(t *testing.T) {
	admin, owner, other, orgRepo, userRepo := prepare(t)
	setOrg(3, registry.KeyReposVisibilityChange, registry.ReposOwners)
	err := CheckVisibility(t.Context(), other, orgRepo)
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "rule repos.visibility_change: only owners of org3")
	require.NoError(t, CheckVisibility(t.Context(), owner, orgRepo))
	require.NoError(t, CheckVisibility(t.Context(), admin, orgRepo))
	require.NoError(t, CheckVisibility(t.Context(), other, userRepo)) // user-owned: outside the policy

	setOrg(3, registry.KeyReposVisibilityChange, registry.ReposOwnersRepoAdmins)
	require.NoError(t, CheckVisibility(t.Context(), other, orgRepo))
}

func TestCheckDeleteTransfer(t *testing.T) {
	admin, owner, other, orgRepo, userRepo := prepare(t)
	// default owners
	err := CheckDeleteTransfer(t.Context(), other, orgRepo, "transfer")
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "rule repos.delete_transfer: only owners and administrators may transfer repositories of org3")
	require.NoError(t, CheckDeleteTransfer(t.Context(), owner, orgRepo, "delete"))
	require.NoError(t, CheckDeleteTransfer(t.Context(), admin, orgRepo, "delete"))
	require.NoError(t, CheckDeleteTransfer(t.Context(), other, userRepo, "delete"))
	setOrg(3, registry.KeyReposDeleteTransfer, registry.ReposRepoAdmins)
	require.NoError(t, CheckDeleteTransfer(t.Context(), other, orgRepo, "delete"))
}

func TestSoftDelete(t *testing.T) {
	_, owner, other, orgRepo, _ := prepare(t)
	ctx := t.Context()

	handled, err := SoftDelete(ctx, other, orgRepo)
	assert.True(t, handled)
	require.ErrorIs(t, err, util.ErrPermissionDenied)

	before := time.Now().Unix()
	handled, err = SoftDelete(ctx, owner, orgRepo)
	require.NoError(t, err)
	assert.True(t, handled)
	d, has, err := slithub_repodeletion_model.Get(ctx, orgRepo.ID)
	require.NoError(t, err)
	require.True(t, has)
	assert.Equal(t, owner.ID, d.DeletedBy)
	assert.InDelta(t, before+30*secondsPerDay, int64(d.DueUnix), 5)

	e := &audit_model.Event{}
	has, err = db.GetEngine(ctx).Where("action = ?", string(ActionRepoDelete)).Get(e)
	require.NoError(t, err)
	require.True(t, has)
	md := map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(e.Metadata), &md))
	assert.Contains(t, e.Metadata, "pending_deletion")
	assert.Contains(t, e.Metadata, "retention_days")

	_, err = repo_model.GetRepositoryByName(ctx, 3, "repo3")
	assert.True(t, repo_model.IsErrRepoNotExist(err))

	handled, err = SoftDelete(ctx, owner, orgRepo)
	assert.True(t, handled)
	require.ErrorIs(t, err, util.ErrNotExist)

	handled, err = SoftDelete(WithPurge(ctx), owner, orgRepo)
	require.NoError(t, err)
	assert.False(t, handled)
}

func TestCheckGroupDeletion(t *testing.T) {
	prepare(t)
	org3 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	setOrg(3, registry.KeyReposDeleteTransfer, registry.ReposRepoAdmins)
	err := CheckGroupDeletion(t.Context(), org3)
	require.ErrorIs(t, err, util.ErrAlreadyExist)
	assert.True(t, strings.Contains(err.Error(), "rule repos.delete_transfer"))
	setOrg(3, registry.KeyReposDeleteTransfer, registry.ReposOwners)
	require.NoError(t, CheckGroupDeletion(t.Context(), org3))

	// an organisation without repositories (org 35 holds none in the fixtures) passes with repo_admins
	empty := &organization.Organization{Name: "s18empty", Type: user_model.UserTypeOrganization, IsActive: true}
	require.NoError(t, organization.CreateOrganization(t.Context(), empty, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})))
	setOrg(empty.ID, registry.KeyReposDeleteTransfer, registry.ReposRepoAdmins)
	require.NoError(t, CheckGroupDeletion(t.Context(), empty))
}

func TestCleanerRegistered(t *testing.T) {
	assert.True(t, slices.Contains(erasure.CleanerNames(), "slithub_repo_deletion"))
}
