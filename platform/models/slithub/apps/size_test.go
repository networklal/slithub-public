// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package apps

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInstallationSize(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	instInstance := &Installation{AppID: 1, Target: TargetInstance}
	require.NoError(t, db.Insert(ctx, instInstance))
	_, before, err := InstallationSize(ctx, instInstance)
	require.NoError(t, err)

	org := &user_model.User{Name: "size-org", LowerName: "size-org", Type: user_model.UserTypeOrganization, IsActive: true}
	require.NoError(t, db.Insert(ctx, org))
	instOrg := &Installation{AppID: 1, Target: TargetOrganization, AccountID: org.ID}
	instUser := &Installation{AppID: 1, Target: TargetUser, AccountID: 2}
	require.NoError(t, db.Insert(ctx, instOrg, instUser))

	for _, user := range []*user_model.User{
		{Name: "size-active", LowerName: "size-active", IsActive: true},
		{Name: "size-inactive", LowerName: "size-inactive"},
		{Name: "size-bot", LowerName: "size-bot", Type: user_model.UserTypeBot, IsActive: true},
	} {
		require.NoError(t, db.Insert(ctx, user))
		require.NoError(t, db.Insert(ctx, &organization.OrgUser{OrgID: org.ID, UID: user.ID}))
	}
	require.NoError(t, db.Insert(ctx,
		&InstallationRepo{InstallationID: instOrg.ID, RepoID: 1},
		&InstallationRepo{InstallationID: instOrg.ID, RepoID: 2},
		&InstallationRepo{InstallationID: instUser.ID, RepoID: 1},
	))
	repos, users, err := InstallationSize(ctx, instOrg)
	require.NoError(t, err)
	assert.EqualValues(t, 2, repos)
	assert.EqualValues(t, 2, users)

	repos, users, err = InstallationSize(ctx, instInstance)
	require.NoError(t, err)
	assert.Zero(t, repos)
	assert.Equal(t, before+1, users)

	repos, users, err = InstallationSize(ctx, instUser)
	require.NoError(t, err)
	assert.EqualValues(t, 1, repos)
	assert.EqualValues(t, 1, users)
}

func TestTokenInstallationID(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	row := &Token{TokenID: 501, InstallationID: 37}
	require.NoError(t, db.Insert(ctx, row))
	id, err := TokenInstallationID(ctx, row.TokenID)
	require.NoError(t, err)
	assert.Equal(t, row.InstallationID, id)

	id, err = TokenInstallationID(ctx, row.TokenID+1)
	require.NoError(t, err)
	assert.Zero(t, id)
}
