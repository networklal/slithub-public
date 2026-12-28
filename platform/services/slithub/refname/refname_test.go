// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package refname

import (
	"strings"
	"testing"

	"gitea.dev/modules/git"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheck(t *testing.T) {
	h40 := strings.Repeat("a", 40)
	h64 := strings.Repeat("B", 64)
	cases := []struct {
		name        string
		branch, tag string // expected rule text, "" = accepted
	}{
		{"a b", ruleSpaces, ruleSpaces},
		{h40, ruleHex40, ruleHex40},
		{strings.ToUpper(h40), ruleHex40, ruleHex40},
		{h64, "", ruleHex64},
		{"refs/heads/x", ruleRefs, ruleRefs},
		{"refs/x", ruleRefs, ruleRefs},
		{"-x", "", ruleDash},
		{"a..b", ruleFormat, ruleFormat},
		{"x~1", ruleFormat, ruleFormat},
		{"x^1", ruleFormat, ruleFormat},
		{"a:b", ruleFormat, ruleFormat},
		{"a?b", ruleFormat, ruleFormat},
		{"a*b", ruleFormat, ruleFormat},
		{"a[b", ruleFormat, ruleFormat},
		{`a\b`, ruleFormat, ruleFormat},
		{"a@{b", ruleFormat, ruleFormat},
		{"a//b", ruleFormat, ruleFormat},
		{"x.lock", ruleFormat, ruleFormat},
		{"a\x01b", ruleFormat, ruleFormat},
		{"main", "", ""},
		{"Release", "", ""},
		{"release", "", ""},
		{"feature/x", "", ""},
		{h40[:39], "", ""},
		{h40 + "a", "", ""},
		{h40[:39] + "g", "", ""},
		{"a-b", "", ""},
	}
	for _, c := range cases {
		for _, tag := range []bool{false, true} {
			want := c.branch
			var err error
			if tag {
				want, err = c.tag, CheckTag(c.name)
			} else {
				err = CheckBranch(c.name)
			}
			if want == "" {
				assert.NoError(t, err, "%q tag=%v", c.name, tag)
				continue
			}
			var e *ErrNameRule
			require.ErrorAs(t, err, &e, "%q tag=%v", c.name, tag)
			assert.Equal(t, want, e.Rule, "%q tag=%v", c.name, tag)
			assert.True(t, IsErrNameRule(err))
			assert.Contains(t, err.Error(), "naming rule: "+want)
		}
	}
	assert.False(t, IsErrNameRule(nil))
}

func TestRefusal(t *testing.T) {
	zero40 := strings.Repeat("0", 40)
	zero64 := strings.Repeat("0", 64)
	id40 := strings.Repeat("1", 40)
	id64 := strings.Repeat("1", 64)
	h40 := strings.Repeat("c", 40)

	for _, z := range [][2]string{{zero40, id40}, {zero64, id64}} {
		msg := Refusal(false, z[0], z[1], git.RefName("refs/heads/"+h40))
		assert.True(t, strings.HasPrefix(msg, "Push refused: branch name"), msg)
		assert.Contains(t, msg, ruleHex40)
		msg = Refusal(false, z[0], z[1], git.RefName("refs/tags/-x"))
		assert.True(t, strings.HasPrefix(msg, "Push refused: tag name"), msg)
		assert.Contains(t, msg, ruleDash)
		assert.Empty(t, Refusal(false, z[0], z[1], git.RefName("refs/heads/ok")))
	}
	// update, deletion, wiki, other refs
	assert.Empty(t, Refusal(false, id40, id40, git.RefName("refs/heads/"+h40)))
	assert.Empty(t, Refusal(false, id40, zero40, git.RefName("refs/heads/"+h40)))
	assert.Empty(t, Refusal(true, zero40, id40, git.RefName("refs/heads/"+h40)))
	assert.Empty(t, Refusal(false, zero40, id40, git.RefName("refs/for/main")))
	assert.Empty(t, Refusal(false, zero40, id40, git.RefName("refs/pull/1/head")))
}

func TestPublished(t *testing.T) {
	r := Published()
	require.Len(t, r, 6)
	texts := []string{ruleSpaces, ruleFormat, ruleRefs, ruleDash, ruleHex40, ruleHex64}
	for i, x := range r {
		assert.Equal(t, texts[i], x.Text)
		assert.Equal(t, i == 3 || i == 5, x.TagsOnly)
	}
	// each published text is the one a check returns
	assert.Equal(t, r[4].Text, CheckBranch(strings.Repeat("a", 40)).(*ErrNameRule).Rule)
}
