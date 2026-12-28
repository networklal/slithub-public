// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo" // registers the repository table for the test database
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFirstOpenChild needs the unittest database (BR-ORG-01-015 #1).
func TestFirstOpenChild(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	org := &user_model.User{Name: "s7foc", LowerName: "s7foc", Type: user_model.UserTypeOrganization}
	require.NoError(t, db.Insert(ctx, org))
	odd := `q'../x`
	for _, r := range []*repo_model.Repository{{Name: "b", LowerName: "b"}, {Name: "a", LowerName: "a"}, {Name: odd, LowerName: odd, IsPrivate: true}} {
		r.OwnerID = org.ID
		_, err := db.GetEngine(ctx).Insert(r)
		require.NoError(t, err)
	}
	check := func(v structs.VisibleType, kind, name string) {
		k, n, err := FirstOpenChild(ctx, org.ID, v)
		require.NoError(t, err)
		assert.Equal(t, kind, k, v.String())
		assert.Equal(t, name, n, v.String())
	}
	check(structs.VisibleTypePrivate, "repository", "a")
	check(structs.VisibleTypeLimited, "", "")

	sg := &user_model.User{Name: "s7foc-sg", LowerName: "s7foc-sg", Type: user_model.UserTypeOrganization, Visibility: structs.VisibleTypeLimited}
	require.NoError(t, db.Insert(ctx, sg))
	require.NoError(t, Insert(ctx, &GroupTree{OrgID: sg.ID, ParentID: org.ID, Segment: "Zz", Depth: 2}))
	check(structs.VisibleTypeLimited, "", "")
	check(structs.VisibleTypePrivate, "subgroup", "Zz")

	_, err := db.GetEngine(ctx).ID(sg.ID).Cols("visibility").Update(&user_model.User{Visibility: structs.VisibleTypePrivate})
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Where("owner_id = ? AND lower_name IN (?, ?)", org.ID, "a", "b").Cols("is_private").Update(&repo_model.Repository{IsPrivate: true})
	require.NoError(t, err)
	check(structs.VisibleTypePrivate, "", "")

	_, err = db.GetEngine(ctx).Where("owner_id = ? AND lower_name = ?", org.ID, odd).Cols("is_private").Update(&repo_model.Repository{IsPrivate: false})
	require.NoError(t, err)
	check(structs.VisibleTypePrivate, "repository", odd)
}
