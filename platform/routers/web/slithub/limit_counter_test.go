// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"testing"

	"gitea.dev/modules/slithub/limit"

	"github.com/stretchr/testify/assert"
)

// TestCreationCounterInstalled proves the wiring of the per-action limits: this package imports
// services/slithub/ratelimit, whose init installs the creation counter (X7-05).
func TestCreationCounterInstalled(t *testing.T) {
	assert.True(t, limit.Installed())
}
