// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAppTokenRequestPath(t *testing.T) {
	assert.True(t, appTokenPath.MatchString("/api/v1/app/installations/12/access_tokens"))
	for _, p := range []string{"/api/v1/app/installations/x/access_tokens", "/api/v1/app/installations/12/access_tokens/x", "/api/v1/user/apps", "/api/v1/app/installations//access_tokens"} {
		assert.False(t, appTokenPath.MatchString(p), p)
	}
}
