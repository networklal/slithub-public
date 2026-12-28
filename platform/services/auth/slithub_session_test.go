// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth // slithub: BR-IAM-01-001

import (
	"testing"

	"gitea.dev/modules/session"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An unused passkey mark does not reach the next sign-in.
func TestSlithubClearSessionKeysForSignInPasskey(t *testing.T) {
	sess := session.NewMockMemStore("dummy-sid")
	require.NoError(t, sess.Set(session.KeySlithubPasskey, true))
	ClearSessionKeysForSignIn(sess)
	assert.Nil(t, sess.Get(session.KeySlithubPasskey))
}
