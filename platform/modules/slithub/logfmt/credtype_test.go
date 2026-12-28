// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package logfmt

import (
	"strings"
	"testing"

	"gitea.dev/modules/slithub/credtype"

	"github.com/stretchr/testify/assert"
)

func TestRedactPrefixedTokens(t *testing.T) {
	v := strings.Repeat("0a", 20)
	for _, e := range credtype.Issued() {
		out := Redact("used " + e.Prefix + "_" + v + " now")
		assert.NotContains(t, out, v, e.Key)
		assert.Contains(t, out, "[redacted]", e.Key)
	}
}
