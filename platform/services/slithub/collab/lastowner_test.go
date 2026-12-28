// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package collab

import (
	"encoding/json"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	erasure_model "gitea.dev/models/slithub/erasure"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/structs"
	org_service "gitea.dev/services/org"
	"gitea.dev/services/slithub/adminflag/adminflagtest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func s21User(t *testing.T, name string) *user_model.User {
	u := &user_model.User{Name: name, Email: name + "@example.com", IsActive: true}
	require.NoError(t, user_model.CreateUser(t.Context(), u, &user_model.Meta{}, &user_model.CreateUserOverwriteOptions{AllowCreateOrganization: optional.Some(true)}))
	return u
}

func s21Org(t *testing.T, owner *user_model.User, name string) *organization.Organization {
	org := &organization.Organization{Name: name, Visibility: structs.VisibleTypePublic, Type: user_model.UserTypeOrganization, IsActive: true}
	require.NoError(t, organization.CreateOrganization(t.Context(), org, owner))
	return org
}

func isOrgOwner(t *testing.T, orgID, uid int64) bool {
	ok, err := organization.IsOrganizationOwner(t.Context(), orgID, uid)
	require.NoError(t, err)
	return ok
}

func TestTakeOverSoleOwnedOrgs(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	u, other := s21User(t, "s21-sole"), s21User(t, "s21-other")
	sole := s21Org(t, u, "s21-sole-org")
	shared := s21Org(t, u, "s21-shared-org")
	sharedOwners, err := organization.GetOwnerTeam(ctx, shared.ID)
	require.NoError(t, err)
	require.NoError(t, org_service.AddTeamMember(ctx, sharedOwners, other))

	// gates: nothing written
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	require.NoError(t, TakeOverSoleOwnedOrgs(ctx, admin, u, false), "purge false")
	require.NoError(t, TakeOverSoleOwnedOrgs(ctx, member, u, true), "non-administrator doer")
	assert.False(t, isOrgOwner(t, sole.ID, admin.ID))
	assert.Zero(t, events(t, ActionOrgOwnerTakeover))
	fakeAdmin := *member
	fakeAdmin.IsAdmin = true
	ok, err := takeOverAllowed(ctx, &fakeAdmin, admin, true)
	require.NoError(t, err)
	assert.False(t, ok, "last active administrator target")
	require.NoError(t, db.Insert(ctx, &erasure_model.Request{Kind: erasure_model.KindDelete, SubjectType: erasure_model.SubjectUser, UserID: u.ID, State: erasure_model.StatePending}))
	require.NoError(t, TakeOverSoleOwnedOrgs(ctx, admin, u, true), "open erasure request")
	assert.False(t, isOrgOwner(t, sole.ID, admin.ID))
	assert.Zero(t, events(t, ActionOrgOwnerTakeover))
	_, err = db.GetEngine(ctx).Where("user_id = ?", u.ID).Delete(new(erasure_model.Request))
	require.NoError(t, err)

	require.NoError(t, TakeOverSoleOwnedOrgs(ctx, admin, u, true))
	assert.True(t, isOrgOwner(t, sole.ID, admin.ID), "administrator added to the sole-owned organisation")
	assert.False(t, isOrgOwner(t, shared.ID, admin.ID), "an organisation with two owners is untouched")
	assert.EqualValues(t, 1, events(t, ActionOrgOwnerTakeover))
	e := &audit_model.Event{}
	has, err := db.GetEngine(ctx).Where("action = ?", string(ActionOrgOwnerTakeover)).Get(e)
	require.NoError(t, err)
	require.True(t, has)
	var md struct {
		Before map[string]any `json:"before"`
		After  map[string]any `json:"after"`
	}
	require.NoError(t, json.Unmarshal([]byte(e.Metadata), &md))
	assert.Equal(t, []any{float64(u.ID)}, md.Before["owner_ids"])
	assert.Equal(t, []any{float64(u.ID), float64(admin.ID)}, md.After["owner_ids"])
	assert.InDelta(t, float64(u.ID), md.After["deleted_user_id"], 0)
}

// TestTakeOverRefusedForLastRegularAdmin (X17f 4.4): no organisation changes hands before a deletion that is refused.
func TestTakeOverRefusedForLastRegularAdmin(t *testing.T) {
	adminflagtest.Reset(t)
	r, s := adminflagtest.Account(t, "regular", true), adminflagtest.Setup(t)
	_, org := adminflagtest.Own(t, r)
	before := adminflagtest.Read(t, r.ID)
	require.NoError(t, TakeOverSoleOwnedOrgs(t.Context(), s, r, true))
	assert.False(t, isOrgOwner(t, org.ID, s.ID))
	adminflagtest.Unchanged(t, r.ID, before, "a takeover that is ruled out")
	adminflagtest.Events(t, nil)
}
