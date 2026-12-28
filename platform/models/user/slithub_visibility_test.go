// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package user_test // slithub: BR-ADMIN-03-005

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPublicProfileWhilePublicRestricted: a person stored as public is hidden from visitors only while
// Public is not allowed; organisations and signed-in viewers see no change.
func TestPublicProfileWhilePublicRestricted(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	person := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	viewer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})

	found := func(actor *user_model.User, kind user_model.UserType, id int64) bool {
		users, _, err := user_model.SearchUsers(t.Context(), user_model.SearchUserOptions{Actor: actor, Types: []user_model.UserType{kind}, UID: id, ListOptions: db.ListOptionsAll})
		require.NoError(t, err)
		return len(users) == 1
	}

	for _, publicAllowed := range []bool{false, true} {
		defer test.MockVariableValue(&setting.Service.AllowedUserVisibilityModesSlice, setting.AllowedVisibility{publicAllowed, true, true})()

		assert.Equal(t, publicAllowed, user_model.IsUserVisibleToViewer(t.Context(), person, nil), "visitor, public allowed: %v", publicAllowed)
		assert.Equal(t, publicAllowed, found(nil, user_model.UserTypeIndividual, person.ID), "visitor search, public allowed: %v", publicAllowed)
		assert.True(t, user_model.IsUserVisibleToViewer(t.Context(), person, viewer))
		assert.True(t, found(viewer, user_model.UserTypeIndividual, person.ID))
		assert.True(t, user_model.IsUserVisibleToViewer(t.Context(), org, nil))
		assert.True(t, found(nil, user_model.UserTypeOrganization, org.ID))
	}
}
