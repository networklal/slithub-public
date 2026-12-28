// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package csvcell

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCell(t *testing.T) {
	for _, s := range []string{"=1+1", "+x", "-x", "@x", " =x", "\tx", "\rx"} {
		assert.Equal(t, "'"+s, Cell(s), s)
	}
	for _, s := range []string{"x", "1", "", "a=b"} {
		assert.Equal(t, s, Cell(s), s)
	}
}
