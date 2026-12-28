// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package grouptree

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPendingDeletion(t *testing.T) {
	Replace([]Node{
		{OrgID: 12, ParentID: 1, Segment: "g2", Depth: 2},
		{OrgID: 13, ParentID: 12, Segment: "g3", Depth: 3},
		{OrgID: 14, ParentID: 1, Segment: "sib", Depth: 2},
	}, map[int64]string{1: "g1"}, nil)
	defer SetPending(nil)
	SetPending([]int64{12})
	assert.True(t, IsPendingDeletion(12))
	assert.True(t, IsPendingDeletion(13))
	assert.False(t, IsPendingDeletion(1))
	assert.False(t, IsPendingDeletion(14))
	SetPending(nil)
	assert.False(t, IsPendingDeletion(12))
	assert.False(t, IsPendingDeletion(13))
}
