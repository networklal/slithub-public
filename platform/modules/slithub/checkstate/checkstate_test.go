// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package checkstate

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestStates(t *testing.T) {
	type want struct{ completed, passing, failing bool }
	all := map[string]want{
		"queued":          {false, false, false},
		"in_progress":     {false, false, false},
		"pending":         {false, false, false},
		"success":         {true, true, false},
		"neutral":         {true, true, false},
		"skipped":         {true, true, false},
		"failure":         {true, false, true},
		"error":           {true, false, true},
		"warning":         {true, false, true},
		"cancelled":       {true, false, true},
		"timed_out":       {true, false, true},
		"action_required": {true, false, true},
		"stale":           {true, false, true},
	}
	assert.Len(t, all, 13)
	longest := 0
	for s, w := range all {
		assert.True(t, Valid(s), s)
		assert.Equal(t, w.completed, Completed(s), s)
		assert.Equal(t, w.passing, Passing(s), s)
		assert.Equal(t, w.failing, Failing(s), s)
		assert.False(t, Passing(s) && Failing(s), s)
		longest = max(longest, len(s))
	}
	assert.LessOrEqual(t, longest, MaxLen)
	for _, s := range []string{"bogus", "completed", "", "Success"} {
		assert.False(t, Valid(s), s)
		assert.False(t, Completed(s), s)
		assert.False(t, Passing(s), s)
		assert.False(t, Failing(s), s)
	}
}
