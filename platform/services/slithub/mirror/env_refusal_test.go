// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mirror

import (
	"testing"

	slithub_mirror_model "gitea.dev/models/slithub/mirror"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/require"
)

// the refusal of a sync is stored in last_error: it names the host and nothing the server resolved
func TestEnvRefusalNamesNoAddress(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer registry.Replace(nil)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: "egress.git_enabled", Value: true}})
	for _, host := range []string{"localhost", "nonexistent.invalid"} {
		_, _, err := Env(t.Context(), &slithub_mirror_model.MirrorSSH{Host: host, Port: "22", AcceptedUnix: 1})
		require.ErrorContains(t, err, "remote address is not allowed", host)
		for _, detail := range []string{"127.0.0.1", "::1", "lookup", "("} {
			require.NotContains(t, err.Error(), detail, host)
		}
	}
}
