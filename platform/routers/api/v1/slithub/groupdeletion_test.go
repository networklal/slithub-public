// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"testing"

	"gitea.dev/models/organization"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRefusePendingGroupHidesPrivateOrg (R6): a non-member writing to a private pending organisation or its team
// gets no 409, so the route answers 404 as before; a member gets 409; GET passes.
func TestRefusePendingGroupHidesPrivateOrg(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 23})
	team := unittest.AssertExistsAndLoadBean(t, &organization.Team{ID: 17})
	grouptree.SetPending([]int64{org.ID})
	t.Cleanup(func() { grouptree.SetPending(nil) })
	for _, c := range []struct {
		path    string
		method  string
		uid     int64
		written bool
	}{
		{"/api/v1/orgs/" + org.Name, "PATCH", 4, false},
		{"/api/v1/teams/17/members/user4", "PUT", 4, false},
		{"/api/v1/orgs/" + org.Name, "PATCH", 5, true},
		{"/api/v1/teams/17/members/user4", "PUT", 5, true},
		{"/api/v1/orgs/" + org.Name, "GET", 5, false},
	} {
		ctx, resp := contexttest.MockAPIContext(t, c.method+" "+c.path)
		ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: c.uid})
		ctx.Org = &context.APIOrganization{Organization: org, Team: team}
		RefusePendingGroup(ctx)
		assert.Equal(t, c.written, ctx.Written(), "%s %s user %d", c.method, c.path, c.uid)
		if c.written {
			assert.Equal(t, http.StatusConflict, resp.Code)
		}
	}
}
