// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"testing"

	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
)

// TestClientKeyPerDeployToken: BR-PLANS-06-007 Rule 2 (contract S43b section 2): each deploy token is counted on
// its own, never under a user's key; ClientKey serves the registry and the Git surface alike.
func TestClientKeyPerDeployToken(t *testing.T) {
	a, b := user_model.NewDeployKeyUserWithKeyID(7), user_model.NewDeployKeyUserWithKeyID(8)
	assert.Equal(t, "d:7", ClientKey(a, "10.0.0.1:1"))
	assert.Equal(t, "d:8", ClientKey(b, "10.0.0.1:1"))
	assert.NotEqual(t, ClientKey(a, "10.0.0.1:1"), ClientKey(b, "10.0.0.1:1"))
	u := &user_model.User{ID: 7}
	assert.Equal(t, "u:7", ClientKey(u, "10.0.0.1:1"))
	assert.NotEqual(t, ClientKey(u, "10.0.0.1:1"), ClientKey(a, "10.0.0.1:1"), "a deploy token never shares a user's key")
	assert.Equal(t, "u:-3", ClientKey(user_model.NewDeployKeyUser(), "10.0.0.1:1"), "a deploy key user without a key ID keeps the user form")
}
