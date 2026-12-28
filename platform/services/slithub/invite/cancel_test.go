// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package invite

import (
	"net/http"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_share "gitea.dev/models/slithub/share"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCancelAllFor(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	for _, inv := range []*slithub_share.Invitation{
		{Kind: slithub_share.KindTeam, TeamID: 1, OrgID: 3, Email: "Pat@example.com", CreatedUnix: 1},
		{Kind: slithub_share.KindRepo, RepoID: 3, Email: "pat@example.com", CreatedUnix: 1},
		{Kind: slithub_share.KindRepo, RepoID: 3, Email: "other@example.com", CreatedUnix: 1},
	} {
		require.NoError(t, db.Insert(ctx, inv))
	}
	_, err := CancelAllFor(ctx, usr(t, 8), org, "pat@example.com")
	assert.Equal(t, http.StatusForbidden, status(err))
	_, err = CancelAllFor(ctx, usr(t, 2), org, "not-an-address")
	assert.Equal(t, http.StatusUnprocessableEntity, status(err))
	n, err := CancelAllFor(ctx, usr(t, 2), org, "pat@example.com")
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.EqualValues(t, 2, events(t, string(ActionInvitationDelete)))
	unittest.AssertCount(t, &slithub_share.Invitation{}, 1)
}
