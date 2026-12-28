// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package grouptree

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// g1 (1) -> g2 (12); top (30) was g1/seg and is top-level now; redirect g1/seg -> 30
func fillTop() {
	Replace([]Node{{OrgID: 12, ParentID: 1, Segment: "g2", Depth: 2}},
		map[int64]string{1: "g1", 30: "top"}, []Redirect{{LowerOldPath: "g1/seg", OrgID: 30}})
}

func TestRewriteRedirectToRoot(t *testing.T) {
	fillTop()
	p, moved := Rewrite("/g1/seg/r.git/info/refs", "service=git-upload-pack")
	assert.Equal(t, "/top/r.git/info/refs", p)
	if assert.NotNil(t, moved) {
		assert.Equal(t, "/top/r.git/info/refs?service=git-upload-pack", moved.Location)
		assert.Equal(t, int64(30), moved.OrgID)
	}
	_, ok := PathOf(30)
	assert.False(t, ok) // a root has no tree path
	assert.False(t, IsSubgroup(30))
}

func TestOwnerNameRedirectToRoot(t *testing.T) {
	fillTop()
	assert.Equal(t, "top", OwnerName("g1/seg"))
	assert.Equal(t, "sg-12", OwnerName("g1/g2"))
}

func TestWebPath(t *testing.T) {
	fill()
	assert.Equal(t, "/g1/g2/r.git/info/refs?service=x", WebPath("/sg-12/r.git/info/refs?service=x", 12))
	assert.Equal(t, "/g1/g2", WebPath("/sg-12", 12))
	assert.Equal(t, "/api/v1/orgs/sg-12", WebPath("/api/v1/orgs/sg-12", 12))
	assert.Equal(t, "/sg-123/x", WebPath("/sg-123/x", 12)) // another owner
	assert.Equal(t, "/user2/repo", WebPath("/user2/repo", 2)) // not a subgroup
}

func TestInternalRenameMarker(t *testing.T) {
	ctx := WithInternalRename(t.Context(), 7)
	assert.True(t, InternalRenameAllowed(ctx, 7, "sg-7"))
	assert.False(t, InternalRenameAllowed(ctx, 7, "sg-8"))
	assert.False(t, InternalRenameAllowed(ctx, 8, "sg-8"))
	assert.False(t, InternalRenameAllowed(t.Context(), 7, "sg-7"))
}
