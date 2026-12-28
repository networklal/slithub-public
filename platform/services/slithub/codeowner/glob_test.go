// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package codeowner

import (
	"strings"
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"

	"github.com/dlclark/regexp2/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGlobToRegexp(t *testing.T) { // slithub: BR-REPO-06-015
	for _, c := range []struct {
		glob      string
		owns, not []string
	}{
		{"y.txt", []string{"y.txt", "deep/x/y.txt"}, []string{"deep/x/zy.txt", "yxtxt", "y.txt\n"}},
		{"/build/logs/", []string{"build/logs/x.log"}, []string{"src/build/logs/x.log", "build/logs"}},
		{"docs/", []string{"docs/a.md", "sub/docs/b.md", "docs/a\nb.md", "s\nub/docs/x.md"}, []string{"docsx/a.md", "docs"}},
		{"/apps/github", []string{"apps/github", "apps/github/x.go"}, []string{"apps/githubx/x.go"}},
		{"/src/*.go", []string{"src/m.go", "src/a\nb.go"}, []string{"src/deep/m.go", "src/m.gox"}},
		{"/v?.txt", []string{"v1.txt"}, []string{"v10.txt", "v/.txt"}},
		{"/a/**/z.md", []string{"a/z.md", "a/b/c/z.md", "a/b\nc/z.md"}, []string{"b/a/z.md"}},
		{"/rel/v1.0/", []string{"rel/v1.0/n.txt"}, []string{"rel/v1x0/n.txt"}},
		{"*", []string{"a", "a/b/c"}, nil},
		{"docs/public/**", []string{"docs/public/p.md"}, []string{"docs/private/p.md"}},
		{"a+b.txt", []string{"a+b.txt"}, []string{"aab.txt"}},
		{"(x).md", []string{"(x).md"}, []string{"x.md"}},
		{"x[1].md", []string{"x[1].md"}, []string{"x1.md"}},
	} {
		expr, err := globToRegexp(c.glob)
		require.NoError(t, err, c.glob)
		re, err := regexp2.Compile(expr, regexp2.Singleline) // as parser.line does
		require.NoError(t, err, c.glob)
		for want, paths := range map[bool][]string{true: c.owns, false: c.not} {
			for _, p := range paths {
				got, err := re.MatchString(p)
				require.NoError(t, err)
				assert.Equal(t, want, got, "%q on %q", c.glob, p)
			}
		}
	}
	for long, short := range map[string]string{"**/**/z.md": "**/z.md", "a***b": "a*b"} {
		got, err := globToRegexp(long)
		require.NoError(t, err)
		want, err := globToRegexp(short)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
	for _, p := range []string{"", "/", "//"} {
		_, err := globToRegexp(p)
		assert.Error(t, err, "%q", p)
	}
}

func TestIsGlob(t *testing.T) { // slithub: BR-REPO-06-015
	for _, s := range []string{"# syntax: glob", "#syntax:GLOB", "  # Syntax : glob  ", "# syntax: glob\r\nx", "\ufeff# syntax: glob\n"} {
		assert.True(t, isGlob(s), "%q", s)
	}
	for _, s := range []string{"# owners\n# syntax: glob", "# syntax: regexp", "# syntax: globby", ""} {
		assert.False(t, isGlob(s), "%q", s)
	}
}

func TestLint(t *testing.T) { // slithub: BR-REPO-06-015
	got := Lint("/docs/ @a\n")
	require.Len(t, got, 1)
	assert.Contains(t, got[0], "Line: 1")
	assert.Contains(t, got[0], `ends in "/"`)
	assert.Contains(t, got[0], "write /docs/.*")
	assert.Empty(t, Lint("# syntax: glob\n/docs/ @a\n"))
	got = Lint("!docs/.* @a\n!x @a\n")
	require.Len(t, got, 1)
	assert.Contains(t, got[0], "owns no path")
	assert.Empty(t, Lint(".* @a\n!docs/.* @a\n"))
	assert.Empty(t, Lint("# comment\n\n!x\n"))
}

// TestFileWarningsLint: Lint runs only on content the parse accepted (the tokenizer is quadratic in a long token).
func TestFileWarningsLint(t *testing.T) { // slithub: BR-REPO-06-015
	require.NoError(t, unittest.PrepareTestDatabase())
	stubLookups(t)
	warningsOf := func(content string) []string {
		f := newFixture(t, map[string]string{"CODEOWNERS": content})
		gitRepo, err := git.OpenRepositoryLocal(t.Context(), f.dir)
		require.NoError(t, err)
		defer gitRepo.Close()
		commit, err := gitRepo.GetCommit(t.Context(), f.git("rev-parse", "main"))
		require.NoError(t, err)
		blob, err := commit.GetBlobByPath(t.Context(), gitRepo, "CODEOWNERS")
		require.NoError(t, err)
		return FileWarnings(t.Context(), blob)
	}
	got := warningsOf("/docs/ @user2\n")
	require.Len(t, got, 1)
	assert.Contains(t, got[0], `ends in "/"`)
	got = warningsOf("/docs/ @user2\n" + strings.Repeat("a", 20000) + "\n")
	require.Len(t, got, 1)
	assert.Contains(t, got[0], "could not be evaluated")
}
