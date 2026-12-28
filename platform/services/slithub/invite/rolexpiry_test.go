// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package invite

import (
	"testing"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_share "gitea.dev/models/slithub/share"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/test"
	"gitea.dev/services/slithub/internal/rolexpiry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// X15-11 (e): without the role expiry hook the expiry fails closed and the collaboration stays.
func TestExpireRoleWithoutHookFailsClosed(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	defer test.MockVariableValue(&rolexpiry.ExpireCollaboratorRole, nil)()
	require.NoError(t, db.Insert(ctx, &repo_model.Collaboration{RepoID: 3, UserID: 4, Mode: perm.AccessModeRead}))
	require.NoError(t, slithub_share.SetExpiry(ctx, slithub_share.KindRepo, 3, 4, time.Now().Unix()-60, 2))
	es, err := slithub_share.AllExpiries(ctx)
	require.NoError(t, err)
	var e *slithub_share.AccessExpiry
	for _, x := range es {
		if x.Kind == slithub_share.KindRepo && x.TargetID == 3 && x.UserID == 4 {
			e = x
		}
	}
	require.NotNil(t, e)
	err = expire(ctx, usr(t, 1), e)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "role expiry hook not set")
	unittest.AssertExistsAndLoadBean(t, &repo_model.Collaboration{RepoID: 3, UserID: 4})
	unittest.AssertExistsAndLoadBean(t, &slithub_share.AccessExpiry{Kind: slithub_share.KindRepo, TargetID: 3, UserID: 4})
}
