// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/url"
	"testing"

	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
)

func TestPushRulesChangedValues(t *testing.T) { // slithub: BR-REPO-06-005
	current := map[string]any{
		registry.KeyPushRejectSecretFiles: false, registry.KeyPushRejectSecrets: true, registry.KeyPushRequireSignedCommits: false,
		registry.KeyPushRejectPartialSignatures: false,
		registry.KeyPushBranchNamePattern:       "^main$", registry.KeyPushCommitMessagePattern: "", registry.KeyPushAuthorEmailDomains: "",
		registry.KeyPushForbiddenFileNames: "",
	}
	// nothing changed: an unchecked box is absent from the form
	same := url.Values{registry.KeyPushRejectSecrets: {"on"}, registry.KeyPushBranchNamePattern: {"^main$"}}
	assert.Empty(t, changedValues(same, current, nil))

	// one switch turned on
	form := url.Values{registry.KeyPushRejectSecretFiles: {"on"}, registry.KeyPushRejectSecrets: {"on"}, registry.KeyPushBranchNamePattern: {"^main$"}}
	assert.Equal(t, map[string]any{registry.KeyPushRejectSecretFiles: true}, changedValues(form, current, nil))

	partial := url.Values{registry.KeyPushRejectSecrets: {"on"}, registry.KeyPushBranchNamePattern: {"^main$"}, registry.KeyPushRejectPartialSignatures: {"on"}} // slithub: BR-REPO-06-009
	assert.Equal(t, map[string]any{registry.KeyPushRejectPartialSignatures: true}, changedValues(partial, current, nil))

	// a switch turned off and a pattern changed
	form = url.Values{registry.KeyPushBranchNamePattern: {"^dev$"}}
	assert.Equal(t, map[string]any{registry.KeyPushRejectSecrets: false, registry.KeyPushBranchNamePattern: "^dev$"}, changedValues(form, current, nil))

	// a locked key that the form leaves out (a disabled input) is not a change; one the form carries is
	locked := map[string]bool{registry.KeyPushRejectSecrets: true}
	assert.Empty(t, changedValues(url.Values{registry.KeyPushBranchNamePattern: {"^main$"}}, current, locked))
	current[registry.KeyPushRejectSecrets] = false
	assert.Equal(t, map[string]any{registry.KeyPushRejectSecrets: true}, changedValues(url.Values{registry.KeyPushRejectSecrets: {"on"}, registry.KeyPushBranchNamePattern: {"^main$"}}, current, locked))
}
