// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package reviewer

import (
	"testing"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCodeOwnerRequests(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	user := func(id int64) *user_model.User { return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}) }
	collaborate(t, 1, 4, perm.AccessModeWrite)
	collaborate(t, 1, 5, perm.AccessModeRead)
	collaborate(t, 1, 8, perm.AccessModeWrite)
	owners := map[int64]*user_model.User{2: user(2), 4: user(4), 5: user(5), 8: user(8)}
	pr := &issues_model.PullRequest{BaseRepoID: 1}

	// write users kept (the owner has no collaboration row), the read user dropped; every owner of every rule stays
	users, teams, err := CodeOwnerRequests(ctx, pr, user(2), nil, owners, nil)
	require.NoError(t, err)
	assert.ElementsMatch(t, []int64{2, 4, 8}, keys(users))
	assert.Empty(t, teams)

	// the poster may not change requests (read collaborator): nothing
	users, _, err = CodeOwnerRequests(ctx, pr, user(5), nil, owners, nil)
	require.NoError(t, err)
	assert.Empty(t, users)

	// a human reviewer is set (a user other than the poster, or a team): nothing; the poster's own row does not count
	users, _, err = CodeOwnerRequests(ctx, pr, user(2), issues_model.ReviewList{{ReviewerID: 4}}, owners, nil)
	require.NoError(t, err)
	assert.Empty(t, users)
	_, teams, err = CodeOwnerRequests(ctx, pr, user(2), issues_model.ReviewList{{ReviewerTeamID: 3}}, owners, map[string]*organization.Team{"3/1": {ID: 1, OrgID: 3, IncludesAllRepositories: true, AccessMode: perm.AccessModeWrite}})
	require.NoError(t, err)
	assert.Empty(t, teams)
	users, _, err = CodeOwnerRequests(ctx, pr, user(2), issues_model.ReviewList{{ReviewerID: 2}}, owners, nil)
	require.NoError(t, err)
	assert.Len(t, users, 3)

	// teams: a write team with access kept, a read team and a write team without the repository dropped
	orgPR := &issues_model.PullRequest{BaseRepoID: 3}
	require.NoError(t, orgPR.LoadBaseRepo(ctx))
	_, teams, err = CodeOwnerRequests(ctx, orgPR, user(2), nil, nil, map[string]*organization.Team{
		"w":     {ID: 901, OrgID: 3, IncludesAllRepositories: true, AccessMode: perm.AccessModeWrite},
		"r":     {ID: 902, OrgID: 3, IncludesAllRepositories: true, AccessMode: perm.AccessModeRead},
		"other": {ID: 903, OrgID: 3, AccessMode: perm.AccessModeWrite},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"w"}, keys(teams))
}

func keys[K comparable, V any](m map[K]V) []K {
	out := make([]K, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
