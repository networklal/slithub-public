// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package wikipage

import (
	"strconv"
	"testing"

	"gitea.dev/modules/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPageCommits(t *testing.T) {
	r := newRepo(t)
	history := func(p string) []string {
		ids, err := PageCommits(t.Context(), r.repo, "main", p)
		require.NoError(t, err)
		return ids
	}
	save := func(old, p, content string) string {
		r.stage(SavePlan{OldPath: old, NewPath: p, Content: []byte(content)})
		return r.head
	}
	first := save("", "A.md", "the text of page a, long enough to be paired")
	second := save("A.md", "B.md", "the text of page a, long enough to be paired")
	third := save("B.md", "C.md", "the text of page a, long enough to be paired")
	assert.Equal(t, []string{third, second, first}, history("C.md"), "both renames are followed")

	back := save("C.md", "A.md", "the text of page a, long enough to be paired")
	assert.Equal(t, []string{back, third, second, first}, history("A.md"), "each commit once")

	copied := save("", "Copy.md", "the text of page a, long enough to be paired")
	assert.Equal(t, []string{copied}, history("Copy.md"), "a copy is no rename")

	own := save("", "Own.md", "own text")
	moved := save("Own.md", "Moved.md", "own text")
	assert.Equal(t, []string{moved, own}, history("Moved.md"))

	save("", "Third.md", "the same text in two pages, long enough to be paired")
	source := save("", "Src.md", "the same text in two pages, long enough to be paired")
	dst := save("Src.md", "Dst.md", "the same text in two pages, long enough to be paired")
	assert.Equal(t, []string{dst, source}, history("Dst.md"), "its own earlier commits, not those of the third page")

	var want []string
	for i := range setting.Git.CommitsRangeSize + 5 {
		want = append([]string{save("P.md", "P.md", "v"+strconv.Itoa(i))}, want...)
		save("", "Noise"+strconv.Itoa(i)+".md", "n"+strconv.Itoa(i))
	}
	assert.Equal(t, want, history("P.md"))
}
