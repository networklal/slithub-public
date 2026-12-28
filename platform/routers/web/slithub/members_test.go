// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/structs"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// s21Org creates an organisation owned by owner and renames it to its internal name sg-<id>.
func s21Org(t *testing.T, ownerID int64, vis structs.VisibleType) *organization.Organization {
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: ownerID})
	org := &organization.Organization{Name: "s21-tmp", Visibility: vis, Type: user_model.UserTypeOrganization, IsActive: true}
	require.NoError(t, organization.CreateOrganization(t.Context(), org, owner))
	org.Name = grouptree.InternalName(org.ID)
	org.LowerName = org.Name
	_, err := db.GetEngine(t.Context()).ID(org.ID).Cols("name", "lower_name").Update(org.AsUser())
	require.NoError(t, err)
	return org
}

// TestGroupSettingsInheritedOwner runs the real route chain: UserAssignmentWeb, OrgAssignment (with the org.go
// hook of BR-ORG-02-012 #1), GroupSettings. org3 (user2 owner, user28 member) is the parent of a child user4 created.
func TestGroupSettingsInheritedOwner(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	child := s21Org(t, 4, structs.VisibleTypePublic)
	unrelated := s21Org(t, 4, structs.VisibleTypePrivate)
	grouptree.Replace([]grouptree.Node{{OrgID: child.ID, ParentID: 3, Segment: "child", Depth: 2}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })

	run := func(org *organization.Organization, doer int64) *httptest.ResponseRecorder {
		ctx, resp := contexttest.MockContext(t, "/"+org.Name+"/-/settings")
		ctx.SetPathParam("username", org.Name)
		contexttest.LoadUser(t, ctx, doer)
		for _, h := range []func(*context.Context){context.UserAssignmentWeb(), context.OrgAssignment(context.OrgAssignmentOptions{}), GroupSettings} {
			if ctx.Written() {
				break
			}
			h(ctx)
		}
		return resp
	}

	resp := run(child, 2)
	assert.Equal(t, http.StatusSeeOther, resp.Code, "parent owner who did not create the child")
	loc := resp.Header().Get("Location")
	assert.True(t, strings.HasSuffix(loc, "/"+child.Name+"/settings"), loc)

	assert.Equal(t, http.StatusNotFound, run(child, 28).Code, "plain member of the parent")
	assert.Equal(t, http.StatusNotFound, run(unrelated, 2).Code, "same user on an unrelated private root")
}
