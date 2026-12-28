// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"testing"

	repo_model "gitea.dev/models/repo"

	"github.com/stretchr/testify/assert"
)

func TestParseRole(t *testing.T) {
	for _, role := range []string{"owner", "admin", "write", "read"} {
		opts := repo_model.SearchRepoOptions{}
		assert.Empty(t, dashboardFilter{Role: role}.apply(&opts, 2), role)
		assert.NotNil(t, opts.SlithubCond, role)
	}
	opts := repo_model.SearchRepoOptions{}
	assert.Equal(t, "Invalid role: superuser", dashboardFilter{Role: "superuser"}.apply(&opts, 2))
}

func TestDashboardModeNeedsDoer(t *testing.T) {
	for _, f := range []dashboardFilter{{Mode: "personal"}, {Mode: "starred"}, {Mode: "admin"}, {Mode: "contributed"}, {Mode: "archived"}, {Role: "read"}} {
		opts := repo_model.SearchRepoOptions{}
		assert.Equal(t, "Sign-in required for this filter", f.apply(&opts, 0), "%+v", f)
	}
	// the doer's modes take the doer, never a form user ID
	opts := repo_model.SearchRepoOptions{OwnerID: 7, StarredByID: 7}
	assert.Empty(t, dashboardFilter{Mode: "starred"}.apply(&opts, 2))
	assert.EqualValues(t, 0, opts.OwnerID)
	assert.EqualValues(t, 2, opts.StarredByID)
	opts = repo_model.SearchRepoOptions{}
	assert.Empty(t, dashboardFilter{Sort: "relevance"}.apply(&opts, 0))
	assert.True(t, opts.SlithubRelevance)
}
