// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issues_test // slithub: BR-REPO-01-029

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOwnerBoardInternalIssues: the owner-level issue list gives a restricted member nothing from an internal
// repository without a grant.
func TestOwnerBoardInternalIssues(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	// repo32 is a public repository of the organisation org3, team 7 holds it
	require.NoError(t, slithub_repovisibility_model.SetInternal(ctx, 32, true))
	defer func() { require.NoError(t, slithub_repovisibility_model.SetInternal(ctx, 32, false)) }()
	require.NoError(t, db.Insert(ctx, &issues_model.Issue{RepoID: 32, Index: 9001, PosterID: 2, Title: "internal"}))
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	restricted := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 29})
	employee := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	for _, u := range []*user_model.User{restricted, employee} {
		require.NoError(t, db.Insert(ctx, &organization.OrgUser{UID: u.ID, OrgID: org.ID}))
	}
	sees := func(u *user_model.User) bool {
		issues, err := issues_model.Issues(ctx, &issues_model.IssuesOptions{Owner: org, Doer: u})
		require.NoError(t, err)
		for _, i := range issues {
			if i.RepoID == 32 {
				return true
			}
		}
		return false
	}
	assert.False(t, sees(restricted), "restricted member without a grant")
	assert.True(t, sees(employee), "employee member")
	require.NoError(t, db.Insert(ctx, &organization.TeamUser{OrgID: org.ID, TeamID: 7, UID: restricted.ID}))
	assert.True(t, sees(restricted), "restricted member with a team grant")
}
