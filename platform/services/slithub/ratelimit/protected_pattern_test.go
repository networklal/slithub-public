// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"testing"

	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProtectedPathPattern(t *testing.T) {
	t.Run("BR-IAM-03-002 #13 POSTs to the ACS beyond ratelimit.protected_post_limit from one address are refused", func(t *testing.T) {
		// fixed restores the registry in t.Cleanup (A-88)
		fixed(t, map[string]any{registry.KeyRatelimitProtectedPostLimit: int64(2)})
		entry, ok := protectedPath("/user/login")
		assert.True(t, ok, "exact entries still match")
		assert.Equal(t, "/user/login", entry)
		a, ok := protectedPath("/user/saml/a/acs")
		require.True(t, ok)
		b, ok := protectedPath("/user/saml/b/acs")
		require.True(t, ok)
		assert.Equal(t, "/user/saml/{source}/acs", a)
		assert.Equal(t, a, b, "all sources share one bucket")
		_, ok = protectedPath("/user/saml/a/b/acs")
		assert.False(t, ok, "a placeholder matches one segment")
		_, ok = protectedPath("/user/saml//acs")
		assert.False(t, ok, "a placeholder matches a non-empty segment")

		require.NoError(t, hitProtected(t.Context(), "1.2.3.4:5", a))
		require.NoError(t, hitProtected(t.Context(), "1.2.3.4:5", b))
		require.ErrorContains(t, hitProtected(t.Context(), "1.2.3.4:5", a), "rule ratelimit.protected_post", "the third POST is refused")
		require.NoError(t, hitProtected(t.Context(), "5.6.7.8:5", a), "per address")
	})
}
