// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role // slithub: BR-GOV-02-008

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/auditmeta"
	"gitea.dev/modules/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// delegated is a request of member on whose behalf the service account sa acts.
func delegated(t *testing.T, member, sa int64) context.Context {
	ctx := reqctx.NewRequestContextForTest(t)
	auditmeta.SetDelegate(ctx, auditmeta.Delegate{ID: sa, MemberID: member})
	return ctx
}

func TestTeamAccessDelegated(t *testing.T) {
	prepare(t)
	_, err := db.GetEngine(t.Context()).Exec("UPDATE `user` SET repo_admin_change_team_access = ? WHERE id = ?", false, 3)
	require.NoError(t, err)
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	change := func(ctx context.Context) error { return mayChangeTeamAccess(ctx, member, OrgScope(3)) }
	assert.NoError(t, change(t.Context()))
	assert.ErrorIs(t, change(delegated(t, 2, 5)), util.ErrPermissionDenied)
	require.NoError(t, db.Insert(t.Context(), &organization.TeamUser{OrgID: 3, TeamID: 1, UID: 5}))
	assert.NoError(t, change(delegated(t, 2, 5)))
}
