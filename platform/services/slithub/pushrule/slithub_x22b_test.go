// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule

import (
	"testing"

	"gitea.dev/modules/slithub/gitcap"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// LR-94: a check whose Git output is above the cap fails, so the push is refused; blobs up to scanMax still read.
func TestSlithubX22bCheckOutputCap(t *testing.T) {
	gitRepo, head := mergeRepo(t, "f.txt", "content")
	defer test.MockVariableValue(&maxGitOutput, 16)()
	c := &compiled{Rules: &Rules{}, gitRepo: gitRepo}
	_, err := c.readCommit(t.Context(), head)
	assert.ErrorIs(t, err, gitcap.ErrOutputTooLarge)
	_, err = c.newCommits(t.Context(), head)
	assert.ErrorIs(t, err, gitcap.ErrOutputTooLarge)
	_, err = ScanCommits(t.Context(), gitRepo, []string{head}, 1)
	assert.NoError(t, err, "scanMax admits the output of the scan")
	setInstance(t, registry.KeyPushSecretScanMaxBytes, int64(1))
	_, err = ScanCommits(t.Context(), gitRepo, []string{head}, 1)
	assert.ErrorIs(t, err, gitcap.ErrOutputTooLarge)

	c.scanMax = 1 << 20
	_, err = c.readCommit(t.Context(), head)
	require.NoError(t, err)
}
