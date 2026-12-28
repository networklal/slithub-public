// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package lfsuser

import (
	"testing"

	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func TestSetOff(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	for _, step := range []struct{ off, changed bool }{{false, false}, {true, true}, {true, false}, {false, true}, {false, false}} {
		changed, err := SetOff(ctx, 2, 1, step.off)
		require.NoError(t, err)
		assert.Equal(t, step.changed, changed, "%+v", step)
		off, err := IsOff(ctx, 2)
		require.NoError(t, err)
		assert.Equal(t, step.off, off)
	}
}
