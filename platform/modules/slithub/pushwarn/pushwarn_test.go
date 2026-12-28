// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushwarn

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFormatPrint(t *testing.T) {
	var b bytes.Buffer
	Print(&b, "ok"+Format([]string{"one", "two"}))
	assert.Equal(t, "warning: one\nwarning: two\n", b.String())

	b.Reset()
	Print(&b, "ok"+Format(nil))
	assert.Empty(t, b.String())
}
