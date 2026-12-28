// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actions

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMergeQueueEventMatch(t *testing.T) {
	assert.True(t, canGithubEventMatch("merge_queue", "merge_queue"))
	assert.False(t, canGithubEventMatch("push", "merge_queue"))
	assert.True(t, ShouldEventCreateCommitStatus("merge_queue"))
}
