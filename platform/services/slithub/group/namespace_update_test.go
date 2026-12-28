// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group_test

import (
	"errors"
	"testing"

	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/structs"
	slithub_group "gitea.dev/services/slithub/group"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestUpdateUserVisibilityRefused goes through hook H1 in user_service.UpdateUser (BR-ORG-01-015 #1).
func TestUpdateUserVisibilityRefused(t *testing.T) {
	slithub_group.PrepareLoadedTree(t)
	org := slithub_group.S7Org(t, "s7upd", structs.VisibleTypePublic)
	slithub_group.S7Repo(t, org, "pub", false)

	err := user_service.UpdateUser(t.Context(), org, &user_service.UpdateOptions{Visibility: optional.Some(structs.VisibleTypePrivate)})
	var re *slithub_group.RuleError
	require.True(t, errors.As(err, &re), "%v", err)
	assert.Equal(t, "pub", re.Arg)
	assert.Equal(t, structs.VisibleTypePublic, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: org.ID}).Visibility)
}
