// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecurityEntries(t *testing.T) {
	defaults := map[string]any{
		KeySecurityReferrerPolicy: "strict-origin-when-cross-origin",
		KeySecurityTLSRedirect:    true,
		KeyHstsMaxAgeSeconds:      int64(31536000),
		KeyHstsIncludeSubdomains:  false,
		KeySSHHostKeyRSABits:      int64(3072),
	}
	for key, def := range defaults {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Equal(t, def, e.Default(), key)
		assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes, key)
	}
	e, _ := Lookup(KeySecurityReferrerPolicy)
	_, err := Validate(e, ScopeInstance, "bogus")
	assert.ErrorContains(t, err, "rule enum")
	e, _ = Lookup(KeyHstsMaxAgeSeconds)
	_, err = Validate(e, ScopeInstance, int64(63072001))
	assert.ErrorContains(t, err, "rule max")
}
