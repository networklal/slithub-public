// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuequery

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestScoped(t *testing.T) {
	for text, want := range map[string]bool{"x": false, "is:open x": false, "repo:a/b": true, "user:a": true, "org:o x": true} {
		_, q := Parse(text)
		assert.Equal(t, want, q.Scoped(), text)
	}
}
