// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package replywindow // slithub: BR-COLLAB-02-001

import (
	"testing"
	"time"

	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
)

func TestClosedAt(t *testing.T) {
	const created = timeutil.TimeStamp(1000)
	end := time.Unix(int64(created)+2*86400, 0)
	assert.False(t, ClosedAt(created, end.Add(1000*time.Hour), 0))
	assert.False(t, ClosedAt(created, end.Add(-time.Second), 2))
	assert.False(t, ClosedAt(created, end, 2))
	assert.True(t, ClosedAt(created, end.Add(time.Second), 2))
}
