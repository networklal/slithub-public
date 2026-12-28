// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
)

// TestNameRules checks the S7 hooks in IsUsableUsername and IsUsableRepoName (BR-ORG-01-026 #2, BR-ORG-01-027).
func TestNameRules(t *testing.T) {
	pattern := func(err error) string {
		var p db.ErrNamePatternNotAllowed
		assert.ErrorAs(t, err, &p)
		return p.Pattern
	}
	assert.Equal(t, "explore.*", pattern(user_model.IsUsableUsername("explore.x1")))
	assert.Equal(t, "*.git", pattern(user_model.IsUsableUsername("u1.git")))
	assert.ErrorAs(t, user_model.IsUsableUsername("u--x"), &db.ErrNameCharsNotAllowed{})
	assert.NoError(t, user_model.IsUsableUsername("user2"))

	assert.ErrorAs(t, repo_model.IsUsableRepoName("r--x"), &db.ErrNameCharsNotAllowed{})
	assert.ErrorAs(t, repo_model.IsUsableRepoName("r.git"), &db.ErrNamePatternNotAllowed{})
	assert.NoError(t, repo_model.IsUsableRepoName("r-x_y.z"))
	assert.NoError(t, repo_model.IsUsableRepoName(".profile"))
	assert.True(t, repo_model.IsValidSSHAccessRepoName("a--b"))
}
