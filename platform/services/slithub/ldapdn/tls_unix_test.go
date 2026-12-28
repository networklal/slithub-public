// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build unix

package ldapdn_test

import (
	"path/filepath"
	"syscall"
	"testing"

	"gitea.dev/services/slithub/ldapdn"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPEMFilePipeDoesNotBlock: a pipe without a writer is refused at once.
func TestPEMFilePipeDoesNotBlock(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), "pipe.pem")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))
	assert.Error(t, ldapdn.CheckTLS(ldapdn.TLSOptions{CAFile: pipe}))
}
