// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package names

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestReservedPattern(t *testing.T) {
	reserved := []string{".", "..", "explore", "api", "favicon.ico"}
	for name, want := range map[string]string{
		"explore.alice": "explore.*",
		"Explore.Alice": "explore.*",
		"explorer":      "",
		"alice":         "",
		"bob.git":       "*.git",
		"Bob.GIT":       "*.git",
		"favicon.ico.x": "favicon.ico.*",
		"api.v2":        "api.*",
	} {
		assert.Equal(t, want, ReservedPattern(name, reserved), name)
	}
}

func TestHasConsecutiveSpecial(t *testing.T) {
	for _, n := range []string{"a--b", "a._b", "a__b", "a..b"} {
		assert.True(t, HasConsecutiveSpecial(n), n)
	}
	for _, n := range []string{"a-b_c.d", "repo1", ".profile"} {
		assert.False(t, HasConsecutiveSpecial(n), n)
	}
}
