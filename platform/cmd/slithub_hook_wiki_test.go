// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd // slithub: BR-COLLAB-05-012

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSlithubPreReceiveRepoName(t *testing.T) {
	assert.Equal(t, "repo", slithubPreReceiveRepoName("repo.wiki", true))
	assert.Equal(t, "repo", slithubPreReceiveRepoName("repo", true))
	assert.Equal(t, "repo.wiki", slithubPreReceiveRepoName("repo.wiki", false))
	assert.Equal(t, "repo", slithubPreReceiveRepoName("repo", false))
}
