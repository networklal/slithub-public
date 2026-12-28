// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	"gitea.dev/models/unittest"
	"gitea.dev/services/contexttest"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRefuseHeadOwner(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_ipallow_model.Insert(t.Context(), &slithub_ipallow_model.Entry{OwnerID: 3, CIDR: "192.0.2.0/24", CreatedBy: 1}))
	slithub_ipallow.ResetCache()
	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Where("owner_id = ?", 3).Delete(new(slithub_ipallow_model.Entry))
		slithub_ipallow.ResetCache()
	})

	ctx, _ := contexttest.MockContext(t, "user2/repo1/pulls/3/files/reviews/suggestions/1/apply")
	contexttest.LoadRepo(t, ctx, 1)
	contexttest.LoadUser(t, ctx, 2)
	head := func(id int64) *issues_model.PullRequest {
		return &issues_model.PullRequest{HeadRepo: unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})}
	}
	assert.NotNil(t, refuseHeadOwner(ctx, head(3)), "the head owner's list does not hold the address")
	assert.Nil(t, refuseHeadOwner(ctx, head(1)), "same owner")
	assert.Nil(t, refuseHeadOwner(ctx, &issues_model.PullRequest{}), "no head repository")
}
