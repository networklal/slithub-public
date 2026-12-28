// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package branches

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMergedNames(t *testing.T) {
	out := "aaa refs/heads/zeta\n" +
		"bbb refs/heads/main\n" +
		"\n" +
		"ccc refs/heads/x\n" +
		"ddd refs/tags/x\n" +
		"eee refs/remotes/origin/y\n" +
		"fff refs/heads/feature/a\n" +
		"ggg refs/heads/\n"
	got := mergedNames(out, "main")
	assert.Equal(t, []mergedBranch{{"feature/a", "fff"}, {"x", "ccc"}, {"zeta", "aaa"}}, got)
	// strings.TrimSpace would strip U+00A0 and name the branch "x"; only the separator is cut, so the name keeps it
	assert.Equal(t, []mergedBranch{{"x ", "ccc"}}, mergedNames("ccc refs/heads/x ", "main"))
	assert.Empty(t, mergedNames("", "main"))
}
