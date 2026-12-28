// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-CR-01-007

import (
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"
	"gitea.dev/services/contexttest"
	git_service "gitea.dev/services/git"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The compare page is open to visitors who are not signed in (REQUIRE_SIGNIN_VIEW=false): no user, no filling.
func TestSlithubFillPRTemplate(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	fill := func(t *testing.T, userID int64) any {
		ctx, _ := contexttest.MockContext(t, "user2/repo1/compare/master...branch2")
		if userID != 0 {
			contexttest.LoadUser(t, ctx, userID)
		}
		contexttest.LoadRepo(t, ctx, 1)
		ctx.Data[pullRequestTemplateKey] = "x %{source_branch}"
		ci := &git_service.CompareInfo{BaseRef: git.RefNameFromBranch("master"), HeadRef: git.RefNameFromBranch("branch2")}
		slithubFillPRTemplate(ctx, ci, nil)
		return ctx.Data[pullRequestTemplateKey]
	}
	assert.Equal(t, "x %{source_branch}", fill(t, 0))
	assert.Equal(t, "x branch2", fill(t, 2))
}
