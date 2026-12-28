// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package gitcap

import (
	"strings"
	"testing"

	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	git.RunGitTests(m)
}

// LR-94: output above the cap ends Git with an error and nothing is returned.
func TestSlithubX22bOutputCap(t *testing.T) {
	// more than a pipe buffer, so Git is still writing when the cap is reached
	blob := []byte(strings.Repeat("x", 4<<20))
	dir := t.TempDir()
	_, _, err := gitcmd.NewCommand("init", "-q", "--bare").WithDir(dir).RunStdString(t.Context())
	require.NoError(t, err)
	sha, _, err := gitcmd.NewCommand("hash-object", "-w", "--stdin").WithDir(dir).WithStdinBytes(blob).RunStdString(t.Context())
	require.NoError(t, err)
	cat := func() *gitcmd.Command {
		return gitcmd.NewCommand("cat-file", "blob").AddDynamicArguments(strings.TrimSpace(sha)).WithDir(dir)
	}

	out, capErr := Output(t.Context(), cat(), 1024)
	assert.ErrorIs(t, capErr, ErrOutputTooLarge)
	assert.Nil(t, out)

	out, capErr = Output(t.Context(), cat(), int64(len(blob)))
	require.NoError(t, capErr)
	assert.Equal(t, blob, out)
}
