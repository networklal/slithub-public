// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package checkstate_test

import (
	"testing"

	"gitea.dev/modules/commitstatus"

	"github.com/stretchr/testify/assert"
)

func TestCombine(t *testing.T) {
	c := func(s ...commitstatus.CommitStatusState) commitstatus.CommitStatusState {
		return commitstatus.CommitStatusStates(s).Combine()
	}
	assert.Equal(t, commitstatus.CommitStatusSuccess, c("neutral"))
	assert.Equal(t, commitstatus.CommitStatusFailure, c("success", "stale"))
	assert.Equal(t, commitstatus.CommitStatusPending, c("skipped", "in_progress"))
	assert.Equal(t, commitstatus.CommitStatusFailure, c("action_required"))
	assert.Equal(t, commitstatus.CommitStatusFailure, c("cancelled"))
	assert.Equal(t, commitstatus.CommitStatusFailure, c("timed_out"))
	assert.Equal(t, commitstatus.CommitStatusPending, c("queued"))
	assert.Equal(t, commitstatus.CommitStatusPending, c())
}
