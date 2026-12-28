// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushlimit

import (
	"testing"

	"gitea.dev/modules/git"
	"gitea.dev/modules/private"

	"github.com/stretchr/testify/assert"
)

// TestNewTips: AGit refs/for/* and other namespaces are checked like branches and tags; deletions are not (x3).
func TestNewTips(t *testing.T) {
	opts := &private.HookOptions{
		RefFullNames: []git.RefName{"refs/heads/main", "refs/for/main/topic", "refs/tags/v1", "refs/heads/gone", "refs/notes/commits"},
		NewCommitIDs: []string{"a1", "b2", "c3", "0000000000000000000000000000000000000000", "d4"},
	}
	assert.Equal(t, []string{"a1", "b2", "c3", "d4"}, newTips(opts))
}

func TestJudge(t *testing.T) {
	big := map[string]int64{"aaa": 101 * mebibyte}
	refusal, warnings := judge(big, nil, 50, 100)
	assert.Contains(t, refusal, "Push refused: object aaa is 101 MiB")
	assert.Contains(t, refusal, "rule push.file_block_mb")
	assert.Contains(t, refusal, "git lfs track")
	assert.Empty(t, warnings)

	mid := map[string]int64{"bbb": 60 * mebibyte}
	refusal, warnings = judge(mid, nil, 50, 100)
	assert.Empty(t, refusal)
	assert.Equal(t, []string{"object bbb is 60 MiB, at or above the large-file warning limit of 50 MiB (rule push.file_warn_mb); consider Git LFS (git lfs track)."}, warnings)

	refusal, warnings = judge(big, nil, 50, 0) // block off: the big file only warns
	assert.Empty(t, refusal)
	assert.Len(t, warnings, 1)
	refusal, warnings = judge(mid, nil, 0, 100) // warn off
	assert.Empty(t, refusal)
	assert.Empty(t, warnings)
	refusal, warnings = judge(big, nil, 0, 0) // both off
	assert.Empty(t, refusal)
	assert.Empty(t, warnings)

	paths := map[string]string{"aaa": "a/b.dat", "bbb": "a/b.dat"}
	refusal, _ = judge(big, paths, 50, 100)
	assert.Contains(t, refusal, "(rule push.file_block_mb). File: a/b.dat.")
	_, warnings = judge(mid, paths, 50, 100)
	assert.Equal(t, []string{"object bbb is 60 MiB, at or above the large-file warning limit of 50 MiB (rule push.file_warn_mb); file a/b.dat; consider Git LFS (git lfs track)."}, warnings)
}
