// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package sigblock

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestX509(t *testing.T) {
	data := []byte("msg\n-----BEGIN SIGNED MESSAGE-----\nAAAA\nBBBB\n-----END SIGNED MESSAGE-----\n")
	pos := len("msg\n")
	line := []byte("-----BEGIN SIGNED MESSAGE-----")

	start, end, ok := X509(data, pos, line)
	assert.True(t, ok)
	assert.Equal(t, pos, start)
	assert.Equal(t, "-----BEGIN SIGNED MESSAGE-----\nAAAA\nBBBB\n-----END SIGNED MESSAGE-----", string(data[start:end]))

	_, _, ok = X509([]byte("-----BEGIN SIGNED MESSAGE-----\nAAAA\n"), 0, line)
	assert.False(t, ok, "no end line")

	pgp := []byte("-----BEGIN PGP SIGNATURE-----")
	_, _, ok = X509([]byte("-----BEGIN PGP SIGNATURE-----\nA\n-----END PGP SIGNATURE-----"), 0, pgp)
	assert.False(t, ok, "PGP armor")

	_, _, ok = X509(data, pos, []byte("-----BEGIN SIGNED MESSAGE----- trailing"))
	assert.False(t, ok, "begin line with trailing text")
}
