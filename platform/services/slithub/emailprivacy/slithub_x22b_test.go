// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package emailprivacy

import (
	"net/http"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// LR-94: an address line above the 1 MiB line limit is not collected: the push is refused.
func TestSlithubX22bLongAddressRefused(t *testing.T) {
	prepare(t)
	repo := newRepo(t, "long-address", 0)
	w := newWork(t)
	tree := runGit(t, w.dir, nil, "write-tree")
	c := exec.Command("git", "hash-object", "-w", "-t", "commit", "--stdin")
	c.Dir = w.dir
	c.Stdin = strings.NewReader("tree " + tree + "\nauthor a <" + strings.Repeat("a", 2<<20) + "@example.net> 1 +0000\ncommitter c <c@example.net> 1 +0000\n\nc\n")
	out, err := c.Output()
	require.NoError(t, err)
	sha := strings.TrimSpace(string(out))
	w.store(repo, false, sha, false)

	status, _ := refuse(t.Context(), repo, nil, opts(sha))
	assert.Equal(t, http.StatusInternalServerError, status)
}
