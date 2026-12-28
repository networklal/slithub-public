// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package hostkey

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
)

func signer(t *testing.T) gossh.Signer {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	s, err := gossh.NewSignerFromKey(priv)
	require.NoError(t, err)
	return s
}

func TestSignersFallback(t *testing.T) {
	fb := []gossh.Signer{signer(t)}
	assert.False(t, Running())
	assert.Equal(t, fb, Signers(fb))
	assert.Nil(t, Files())
	stored := []gossh.Signer{signer(t)}
	Store([]string{"/k/gitea.ed25519"}, stored)
	assert.True(t, Running())
	assert.Equal(t, stored, Signers(fb))
	assert.Equal(t, []string{"/k/gitea.ed25519"}, Files())
}
