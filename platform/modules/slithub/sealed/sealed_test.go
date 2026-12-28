// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package sealed

import (
	"strings"
	"testing"
	"time"

	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSealed(t *testing.T) {
	defer test.MockVariableValue(&setting.SecretKey, "sealed-test-key")()
	lc, stop := test.NewLogChecker(log.DEFAULT)
	defer stop()
	lc.Filter("plainmark")

	plain := "plainmark-value"
	a, err := Seal(plain)
	require.NoError(t, err)
	b, err := Seal(plain)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(a, Prefix))
	assert.NotEqual(t, a, b)
	got, err := Open(a)
	require.NoError(t, err)
	assert.Equal(t, plain, got)

	empty, err := Seal("")
	require.NoError(t, err)
	assert.Empty(t, empty)
	got, err = Open("")
	require.NoError(t, err)
	assert.Empty(t, got)

	again, err := Seal(a)
	require.NoError(t, err)
	got, err = Open(again)
	require.NoError(t, err)
	assert.Equal(t, a, got, "a value with the prefix is sealed again")

	hex32 := strings.Repeat("0a1b2c3d", 4)
	_, err = Open(hex32)
	assert.Error(t, err, "a clear hex value is refused, not decrypted")
	assert.Empty(t, Load(hex32, "t.c"))

	stored := a
	func() {
		defer test.MockVariableValue(&setting.SecretKey, "another-key")()
		Store(&stored, Load(stored, "t.c"))
		assert.Equal(t, a, stored, "the cipher text stays under a wrong key")
	}()
	Store(&stored, plain)
	assert.Equal(t, a, stored, "an unchanged value is not sealed again")
	Store(&stored, "plainmark-new")
	got, err = Open(stored)
	require.NoError(t, err)
	assert.Equal(t, "plainmark-new", got)
	Store(&stored, "")
	assert.Empty(t, stored)

	lc.StopMark("sealed-done")
	log.Info("sealed-done")
	filtered, done := lc.Check(5 * time.Second)
	require.True(t, done)
	assert.False(t, filtered[0], "the log holds no value")
}
