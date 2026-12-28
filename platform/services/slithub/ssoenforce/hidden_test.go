// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"
	"testing"

	repo_model "gitea.dev/models/repo"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/web/middleware"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHiddenFilters(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	slithub_ssoenforce_model.ResetCache()
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repos := func() []*repo_model.Repository {
		return []*repo_model.Repository{
			unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}), // user 2's own
			unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}), // org 3
			unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 5}), // org 3
		}
	}
	assert.Len(t, FilterRepos(ctx, nil, user2, repos()), 3, "nothing is hidden while no unit enforces")

	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, org3, 1))
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(func() {
		_ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), org3)
		slithub_ssoenforce_model.ResetCache()
	})

	got := FilterRepos(ctx, nil, user2, repos())
	require.Len(t, got, 1, "BR-IAM-03-008 repositories of an enforcing organisation are left out")
	assert.EqualValues(t, 1, got[0].ID)

	tok := map[string]any{middleware.ContextDataKeyAuthCredential: "access-token:992"}
	_, err := slithub_ssoenforce_model.InsertAuthorization(ctx, &slithub_ssoenforce_model.Authorization{OwnerID: org3, UserID: user2.ID, Kind: slithub_ssoenforce_model.KindToken, CredentialID: 992, CreatedBy: user2.ID})
	require.NoError(t, err)
	assert.Len(t, FilterRepos(ctx, tok, user2, repos()), 3, "an authorized token keeps them")
}

// TestFilterRepoIDs (BR-ORG-04-018, X18b Y-4): repository IDs of an owner whose rule refuses the request are dropped, the
// others kept; the input is returned unchanged while nothing is gated.
func TestFilterRepoIDs(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	slithub_ssoenforce_model.ResetCache()
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	ids := []int64{1, 3} // user 2's own repository, a repository of organisation 3

	got, err := FilterRepoIDs(ctx, nil, nil, user2, ids)
	require.NoError(t, err)
	assert.Equal(t, ids, got, "nothing is gated")

	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, org3, 1))
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(func() {
		_ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), org3)
		slithub_ssoenforce_model.ResetCache()
	})
	got, err = FilterRepoIDs(ctx, nil, nil, user2, ids)
	require.NoError(t, err)
	assert.Equal(t, []int64{1}, got, "the enforcing organisation's repository is dropped")

	tok := map[string]any{middleware.ContextDataKeyAuthCredential: "access-token:993"}
	_, err = slithub_ssoenforce_model.InsertAuthorization(ctx, &slithub_ssoenforce_model.Authorization{OwnerID: org3, UserID: user2.ID, Kind: slithub_ssoenforce_model.KindToken, CredentialID: 993, CreatedBy: user2.ID})
	require.NoError(t, err)
	got, err = FilterRepoIDs(ctx, tok, nil, user2, ids)
	require.NoError(t, err)
	assert.Equal(t, ids, got, "an authorized token keeps both")
}
