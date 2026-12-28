// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestNextRunFromSchedule(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	assert.Equal(t, t0.Add(10*time.Second), nextRun("@every 10s", t0))
	assert.Equal(t, time.Date(2026, 1, 1, 3, 0, 0, 0, time.UTC), nextRun("0 3 * * *", t0))
	assert.Equal(t, time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC), nextRun("@daily", t0))
	assert.True(t, nextRun("", t0).IsZero())
	assert.True(t, nextRun("not a schedule", t0).IsZero())
}
