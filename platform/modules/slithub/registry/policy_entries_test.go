// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPolicyEntries(t *testing.T) {
	keys := []string{
		KeyRepoMaxSizeMB, KeyHooksPreReceiveTimeoutSecs, KeyHooksKillWaitSeconds, KeyHooksOutputMaxBytes,
		KeyHooksNameMaxLength, KeyHooksContentMaxBytes, KeyActionsProtectNewVariables, KeyActionsEnforceTokenPolicy,
		KeyPackagesNpmForwarding, KeyPackagesPypiForwarding, KeyPackagesMavenForwarding, KeyPackagesNpmUpstream,
		KeyPackagesPypiUpstream, KeyPackagesMavenUpstream, KeyPackagesForwardTimeoutSecs, KeyPackagesForwardMaxBytes,
		KeyWebhookAllowedTypes, "egress.packages_enabled",
	}
	for _, k := range keys {
		e, ok := Lookup(k)
		require.True(t, ok, k)
		_, err := Validate(e, "", e.Default())
		assert.NoError(t, err, k)
	}

	types, _ := Lookup(KeyWebhookAllowedTypes)
	for _, v := range []string{"", "*", "gitea", "gitea,slack"} {
		_, err := Validate(types, ScopeInstance, v)
		assert.NoError(t, err, v)
	}
	for _, v := range []string{"gitea,gitea", "*,slack", "nope"} {
		_, err := Validate(types, ScopeInstance, v)
		assert.ErrorContains(t, err, "value: rule hook_type:", v)
	}

	up, _ := Lookup(KeyPackagesNpmUpstream)
	_, err := Validate(up, ScopeInstance, "http://127.0.0.1:9998")
	assert.NoError(t, err)
	for _, v := range []string{"ftp://x", "https://u:p@h", "https://h/?q", "https://h/#f", "/rel"} {
		_, err := Validate(up, ScopeInstance, v)
		assert.ErrorContains(t, err, "value: rule url:", v)
	}

	Replace(nil)
	assert.False(t, Bool(KeyActionsProtectNewVariables, Scope{Kind: ScopeInstance}))
	assert.Equal(t, "*", String(KeyWebhookAllowedTypes, Scope{Kind: ScopeInstance}))
	assert.Panics(t, func() { Bool(KeyWebhookAllowedTypes, Scope{Kind: ScopeInstance}) })
	assert.Panics(t, func() { String(KeyActionsProtectNewVariables, Scope{Kind: ScopeInstance}) })
}
