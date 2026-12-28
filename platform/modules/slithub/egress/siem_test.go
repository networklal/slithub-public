// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package egress

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSIEMDestination(t *testing.T) {
	n := 0
	for _, d := range All {
		if d == DestSIEM {
			n++
		}
	}
	assert.Equal(t, 1, n)
	assert.Equal(t, "egress.siem_enabled", DestSIEM.Key())
}
