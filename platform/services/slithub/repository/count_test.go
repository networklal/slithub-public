// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository_test

import (
	"net/http"
	"testing"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/limit"
	"gitea.dev/modules/slithub/registry"
	slithub_repo_service "gitea.dev/services/slithub/repository"

	_ "gitea.dev/services/slithub/ratelimit" // registers the creation counter

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGraphQLCreateIssueCountsIssueCreate: the GraphQL path counts on issue_create through NewIssue (A-40, X4-24).
func TestGraphQLCreateIssueCountsIssueCreate(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitIssueCreateLimit, Value: int64(2)},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitIssueCreateWindow, Value: int64(3600)},
	})
	t.Cleanup(func() { registry.Replace(nil) })
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5}) // a user no other test of the package counts on
	before := unittest.GetCount(t, &issues_model.Issue{RepoID: 1})

	for range 2 {
		_, err := slithub_repo_service.CreateIssue(t.Context(), doer, false, 1, "counted", "")
		require.NoError(t, err)
	}
	_, err := slithub_repo_service.CreateIssue(t.Context(), doer, false, 1, "refused", "")
	r, ok := limit.AsRefusal(err)
	require.True(t, ok, "%v", err)
	assert.Equal(t, http.StatusTooManyRequests, r.RefusalStatus())
	assert.Contains(t, err.Error(), "rule ratelimit.issue_create")
	assert.Equal(t, before+2, unittest.GetCount(t, &issues_model.Issue{RepoID: 1}), "no third issue row")
}
