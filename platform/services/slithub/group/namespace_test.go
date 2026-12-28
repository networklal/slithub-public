// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"errors"
	"strings"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_group_model "gitea.dev/models/slithub/group"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// S7Org inserts an organisation; exported so the group_test package can use it.
func S7Org(t *testing.T, name string, v structs.VisibleType) *user_model.User {
	u := &user_model.User{Name: name, LowerName: strings.ToLower(name), Type: user_model.UserTypeOrganization, Visibility: v}
	require.NoError(t, db.Insert(t.Context(), u))
	return u
}

// S7Repo inserts a repository row of owner.
func S7Repo(t *testing.T, owner *user_model.User, name string, private bool) *repo_model.Repository {
	r := &repo_model.Repository{OwnerID: owner.ID, OwnerName: owner.Name, Name: name, LowerName: strings.ToLower(name), IsPrivate: private}
	require.NoError(t, db.Insert(t.Context(), r))
	return r
}

func argOf(t *testing.T, err error) any {
	var re *RuleError
	require.True(t, errors.As(err, &re), "%v", err)
	assert.Equal(t, "visibility", re.Rule)
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	return re.Arg
}

func TestCheckParentKind(t *testing.T) {
	PrepareLoadedTree(t)
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	user4 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	org3 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	user31 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 31}) // private, shares no org with user4

	err := CheckParentKind(t.Context(), user4, user2)
	var re *RuleError
	require.True(t, errors.As(err, &re))
	assert.Equal(t, RulePersonalNamespace, re.Rule)
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.NoError(t, CheckParentKind(t.Context(), user4, org3))
	assert.ErrorIs(t, CheckParentKind(t.Context(), user4, user31), util.ErrNotExist)
	assert.ErrorIs(t, CheckParentKind(t.Context(), nil, user2), util.ErrNotExist)
}

func TestCheckVisibilityChange(t *testing.T) {
	PrepareLoadedTree(t)
	ctx := t.Context()
	org := S7Org(t, "s7vis", structs.VisibleTypePublic)
	rb := S7Repo(t, org, "b", false)
	ra := S7Repo(t, org, "a", false)

	assert.Equal(t, "a", argOf(t, CheckVisibilityChange(ctx, org, structs.VisibleTypePrivate)))
	assert.NoError(t, CheckVisibilityChange(ctx, org, structs.VisibleTypeLimited))

	sg := S7Org(t, "s7vis-sg", structs.VisibleTypePublic)
	require.NoError(t, slithub_group_model.Insert(ctx, &slithub_group_model.GroupTree{OrgID: sg.ID, ParentID: org.ID, Segment: "zz", Depth: 2}))
	require.NoError(t, slithub_group_model.Load(ctx))
	assert.Equal(t, "zz", argOf(t, CheckVisibilityChange(ctx, org, structs.VisibleTypeLimited)))
	assert.Equal(t, "zz", argOf(t, CheckVisibilityChange(ctx, org, structs.VisibleTypePrivate)), "subgroups before repositories")

	_, err := db.GetEngine(ctx).ID(sg.ID).Cols("visibility").Update(&user_model.User{Visibility: structs.VisibleTypePrivate})
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).In("id", ra.ID, rb.ID).Cols("is_private").Update(&repo_model.Repository{IsPrivate: true})
	require.NoError(t, err)
	assert.NoError(t, CheckVisibilityChange(ctx, org, structs.VisibleTypePrivate))

	_, err = db.GetEngine(ctx).ID(org.ID).Cols("visibility").Update(&user_model.User{Visibility: structs.VisibleTypePrivate})
	require.NoError(t, err)
	sg = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: sg.ID})
	assert.Nil(t, argOf(t, CheckVisibilityChange(ctx, sg, structs.VisibleTypePublic)), "parent message")

	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	assert.NoError(t, CheckVisibilityChange(ctx, user2, structs.VisibleTypePrivate))
}

// TestCheckAllowedVisibility: a disallowed group level is refused to everyone but a site administrator, also on a
// change of an existing group (BR-REPO-01-030).
func TestCheckAllowedVisibility(t *testing.T) {
	PrepareLoadedTree(t)
	defer test.MockVariableValue(&setting.Service.AllowedUserVisibilityModesSlice, setting.AllowedVisibility{false, true, true})()
	owner, admin := &user_model.User{ID: 2}, &user_model.User{ID: 1, IsAdmin: true}

	err := CheckAllowedVisibility(owner, structs.VisibleTypePublic)
	assert.ErrorContains(t, err, "visibility: rule visibility_mode")
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.Error(t, CheckAllowedVisibility(owner, structs.VisibleType(-1)), "out of range")
	assert.Error(t, CheckAllowedVisibility(owner, structs.VisibleType(3)), "out of range")
	assert.NoError(t, CheckAllowedVisibility(owner, structs.VisibleTypeLimited))
	assert.NoError(t, CheckAllowedVisibility(admin, structs.VisibleTypePublic))
	assert.Error(t, CheckAllowedVisibility(admin, structs.VisibleType(3)), "out of range for everyone")

	// a new subgroup is a new group: an explicit and an inherited level are refused
	parent := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	public := structs.VisibleTypePublic
	for _, v := range []*structs.VisibleType{&public, nil} {
		_, err = CreateSubgroup(t.Context(), owner, parent, CreateOptions{Segment: "t3sub", Visibility: v})
		assert.ErrorContains(t, err, "visibility: rule visibility_mode")
	}

	org := S7Org(t, "t3vis", structs.VisibleTypePrivate)
	assert.ErrorContains(t, CheckVisibilityChange(t.Context(), org, structs.VisibleTypePublic), "visibility_mode")
	assert.NoError(t, CheckVisibilityChange(t.Context(), org, structs.VisibleTypeLimited))
}
