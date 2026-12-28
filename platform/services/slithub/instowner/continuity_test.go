// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package instowner

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	org_model "gitea.dev/models/organization"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtures: organisation 3 has the Owners team 1 with one member; user 1 is a site administrator.
func TestOwnerContinuity(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	ctx := t.Context()
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}))
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	org := unittest.AssertExistsAndLoadBean(t, &org_model.Organization{ID: 3})
	m := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8})

	assert.ErrorIs(t, AddOwner(ctx, admin, org, m), errHasOwner)
	assert.ErrorIs(t, AddOwner(ctx, m, org, m), errAdminOnly)

	_, err := db.GetEngine(ctx).Where("team_id = 1").Delete(new(org_model.TeamUser))
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).ID(1).Cols("num_members").Update(&org_model.Team{NumMembers: 0})
	require.NoError(t, err)
	orgUser := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	assert.ErrorIs(t, AddOwner(ctx, admin, org, orgUser), errActiveUser)
	require.NoError(t, AddOwner(ctx, admin, org, m))
	unittest.AssertExistsAndLoadBean(t, &org_model.TeamUser{TeamID: 1, UID: 8})
	unittest.AssertExistsAndLoadBean(t, &audit_model.Event{Action: ActionOrgOwnerRestore})
	assert.ErrorIs(t, AddOwner(ctx, admin, org, m), errHasOwner)
}
