// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package adminflag_test

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/slithub/adminflag"
	slithub_audit "gitea.dev/services/slithub/audit"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUserRightsValues(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	resetAudit(t)
	ctx := t.Context()
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})

	u.AllowGitHook, u.LoginName = true, "A Person"
	require.NoError(t, adminflag.UpdateUserCols(ctx, u, "allow_git_hook", "login_name"))
	require.NoError(t, adminflag.UpdateUserCols(ctx, u, "allow_git_hook")) // unchanged
	u.FullName = "x"
	require.NoError(t, adminflag.UpdateUserCols(ctx, u, "full_name")) // not a right
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Where("action = ?", string(slithub_audit.ActionUserRightsUpdate)).Find(&es))
	require.Len(t, es, 1)
	md := audit_model.DecodeMetadata(es[0].Metadata)
	assert.Equal(t, false, md["before"].(map[string]any)["allow_git_hook"])
	assert.Equal(t, true, md["after"].(map[string]any)["allow_git_hook"])
	assert.NotContains(t, es[0].Metadata, "A Person")
}
