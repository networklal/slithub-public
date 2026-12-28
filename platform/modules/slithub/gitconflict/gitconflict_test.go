// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package gitconflict

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "gitconflict-home")
	if err != nil {
		panic(err)
	}
	setting.Git.HomePath = home
	code := 1
	if err := git.InitFull(); err == nil {
		code = m.Run()
	}
	_ = os.RemoveAll(home)
	os.Exit(code)
}

func TestParse(t *testing.T) {
	segments, ok := Parse([]byte("a\n<<<<<<< x\no\n=======\nt\n>>>>>>> y\nm\n<<<<<<<\no2\n=======\nt2\n>>>>>>>\n"))
	require.True(t, ok)
	assert.Equal(t, []Segment{{Text: "a\n"}, {Conflict: true, Ours: "o\n", Theirs: "t\n"}, {Text: "m\n"}, {Conflict: true, Ours: "o2\n", Theirs: "t2\n"}}, segments)

	segments, ok = Parse([]byte("=======\r\n<<<<<<< x\r\no\r\n=======\r\nt\r\n>>>>>>> y"))
	require.True(t, ok, "CRLF, a separator outside a block is text, no trailing newline")
	assert.Equal(t, []Segment{{Text: "=======\r\n"}, {Conflict: true, Ours: "o\r\n", Theirs: "t\r\n"}}, segments)

	for name, in := range map[string]string{
		"unclosed":       "<<<<<<< x\no\n=======\nt\n",
		"diff3":          "<<<<<<< x\no\n||||||| b\nb\n=======\nt\n>>>>>>> y\n",
		"nested":         "<<<<<<< x\n<<<<<<< z\n=======\n>>>>>>> y\n",
		"two separators": "<<<<<<< x\no\n=======\nt\n=======\n>>>>>>> y\n",
		"no block":       "a\nb\n",
	} {
		_, ok := Parse([]byte(in))
		assert.False(t, ok, name)
	}
}

func TestHasMarkerLine(t *testing.T) {
	for _, s := range []string{"<<<<<<<", "a\n<<<<<<< x", ">>>>>>>\r"} {
		assert.True(t, HasMarkerLine(s), s)
	}
	for _, s := range []string{"<<<<<<<<", " <<<<<<<", "======="} {
		assert.False(t, HasMarkerLine(s), s)
	}
}

// bareRepo builds commits with a temporary index, so no work tree is needed.
func bareRepo(t *testing.T) (path string, commit func(files map[string]string, parents ...string) string) {
	path = t.TempDir()
	require.NoError(t, git.InitRepositoryLocal(t.Context(), path, true, "sha1"))
	n := 0
	return path, func(files map[string]string, parents ...string) string {
		n++
		env := append(os.Environ(), "GIT_INDEX_FILE="+filepath.Join(path, "idx"+strings.Repeat("x", n)),
			"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com")
		run := func(cmd *gitcmd.Command) string {
			out, _, err := cmd.WithDir(path).WithEnv(env).RunStdString(t.Context())
			require.NoError(t, err)
			return strings.TrimSpace(out)
		}
		for name, content := range files {
			mode := "100644"
			if rest, ok := strings.CutPrefix(content, "exec:"); ok {
				mode, content = "100755", rest
			}
			if rest, ok := strings.CutPrefix(content, "link:"); ok {
				mode, content = "120000", rest
			}
			blob := run(gitcmd.NewCommand("hash-object", "-w", "--stdin").WithStdinBytes([]byte(content)))
			run(gitcmd.NewCommand("update-index", "--add", "--cacheinfo").AddDynamicArguments(mode + "," + blob + "," + name))
		}
		tree := run(gitcmd.NewCommand("write-tree"))
		cmd := gitcmd.NewCommand("commit-tree", "-m", "c").AddDynamicArguments(tree)
		for _, p := range parents {
			cmd.AddOptionValues("-p", p)
		}
		return run(cmd)
	}
}

func workspace(t *testing.T, repoPath string) *Workspace {
	ws, err := NewWorkspace(t.Context(), t.TempDir(), "sha1", filepath.Join(repoPath, "objects"))
	require.NoError(t, err)
	t.Cleanup(ws.Close)
	return ws
}

func TestScanReadCommit(t *testing.T) {
	path, commit := bareRepo(t)
	base := commit(map[string]string{"keep": "k\n", "gone": "1\n", "mode": "1\n"})
	ours := commit(map[string]string{"keep": "k\n", "gone": "2\n", "mode": "2\n", "new.txt": "o\n", "ours": "o\n", "link": "link:a", "bin": "a\x00"}, base)
	theirs := commit(map[string]string{"keep": "k\n", "mode": "exec:3\n", "new.txt": "t\n", "theirs": "t\n", "link": "link:b", "bin": "b\x00"}, base)
	ws := workspace(t, path)

	scan, err := ws.Scan(t.Context(), ours, theirs, 20)
	require.NoError(t, err)
	require.False(t, scan.Clean)
	byPath := map[string]*Entry{}
	for _, e := range scan.Entries {
		byPath[e.Path] = e
	}
	assert.Empty(t, byPath["gone"].Stages[3], "modify/delete")
	assert.Equal(t, "100644", byPath["mode"].Mode2)
	assert.Equal(t, "100755", byPath["mode"].Mode3)
	assert.Equal(t, "120000", byPath["link"].Mode2)
	assert.NotNil(t, byPath["bin"])
	assert.Len(t, byPath["new.txt"].Stages, 2, "add/add has stages 2 and 3")

	tree, err := ws.Git().GetTree(t.Context(), scan.Tree)
	require.NoError(t, err)
	blob, err := tree.GetBlobByPath(t.Context(), ws.Git(), "new.txt")
	require.NoError(t, err)
	data, ok, err := ws.Read(t.Context(), blob, 1<<20)
	require.NoError(t, err)
	require.True(t, ok)
	_, ok = Parse(data)
	assert.True(t, ok)
	exact, ok, err := ws.Read(t.Context(), blob, int64(len(data)))
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, data, exact)
	over, ok, err := ws.Read(t.Context(), blob, int64(len(data))-1)
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Nil(t, over)

	capped, err := ws.Scan(t.Context(), ours, theirs, 1)
	require.NoError(t, err)
	assert.Len(t, capped.Entries, 2)

	clean, err := ws.Scan(t.Context(), ours, base, 20)
	require.NoError(t, err)
	assert.True(t, clean.Clean)

	id, err := ws.Commit(t.Context(), scan.Tree, []File{{Path: "new.txt", Mode: "100644", Content: []byte("both\r\n")}},
		[]string{ours, theirs}, &git.Signature{Name: "u", Email: "u@example.com"}, "msg")
	require.NoError(t, err)
	out, _, err := gitcmd.NewCommand("cat-file", "commit").AddDynamicArguments(id).WithDir(ws.Path()).RunStdString(t.Context())
	require.NoError(t, err)
	assert.Contains(t, out, "parent "+ours+"\nparent "+theirs+"\n")
	assert.NotContains(t, out, "gpgsig")
	for file, want := range map[string]string{"new.txt": "both\r\n", "ours": "o\n", "theirs": "t\n"} {
		got, _, err := gitcmd.NewCommand("cat-file", "blob").AddDynamicArguments(id + ":" + file).WithDir(ws.Path()).RunStdString(t.Context())
		require.NoError(t, err)
		assert.Equal(t, want, got, file)
	}
}
