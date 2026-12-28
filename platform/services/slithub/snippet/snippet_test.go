// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package snippet

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	snippet_model "gitea.dev/models/slithub/snippet"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/setting"
	slithub_limit "gitea.dev/modules/slithub/limit"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	_ "gitea.dev/models"
	_ "gitea.dev/models/actions"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

// prepare resets the database and the snippet repositories: the IDs start again in every test.
func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, util.RemoveAllWithRetry(filepath.Join(setting.RepoRootPath, snippet_model.Dir)))
}

func load(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func create(t *testing.T, doer *user_model.User, level string) *snippet_model.Snippet {
	s, err := Create(t.Context(), doer, CreateOptions{Title: "title", Description: "desc", Content: "first line", Visibility: &level})
	require.NoError(t, err)
	return s
}

func gitOut(t *testing.T, s *snippet_model.Snippet, cmd *gitcmd.Command) string {
	out, _, err := cmd.WithRepo(snippet_model.StorageRepo(s.ID)).RunStdString(t.Context())
	require.NoError(t, err)
	return strings.TrimSpace(out)
}

func assertReceiveSettings(t *testing.T, s *snippet_model.Snippet) {
	for _, key := range []string{"receive.denyDeletes", "receive.denyNonFastForwards"} {
		assert.Equal(t, "true", gitOut(t, s, gitcmd.NewCommand("config", "--get").AddDynamicArguments(key)), key)
	}
}

func rows(t *testing.T) int64 {
	n, err := db.GetEngine(t.Context()).Count(new(snippet_model.Snippet))
	require.NoError(t, err)
	return n
}

func setSwitch(value any) {
	registry.Replace([]registry.Value{{Key: registry.KeySnippetsUnlistListed, ScopeKind: registry.ScopeInstance, Value: value}})
}

func TestCreate(t *testing.T) {
	prepare(t)
	doer := load(t, 2)
	s := create(t, doer, snippet_model.Internal)
	assert.Equal(t, doer.ID, s.OwnerID)
	assert.True(t, s.WasListed)
	assert.Equal(t, "Create snippet|"+doer.NewGitSig().Name, gitOut(t, s, gitcmd.NewCommand("log", "--format=%s|%an", "refs/heads/main")))
	assert.Equal(t, "refs/heads/main", gitOut(t, s, gitcmd.NewCommand("symbolic-ref", "HEAD")))
	assertReceiveSettings(t, s)
	files, more, _, err := Files(t.Context(), doer, s)
	require.NoError(t, err)
	require.Len(t, files, 1)
	assert.Zero(t, more)
	assert.Equal(t, File{Path: "snippet.txt", Content: "first line"}, *files[0])
	for _, level := range []string{snippet_model.Private, snippet_model.Unlisted} {
		assert.False(t, create(t, doer, level).WasListed, level)
	}
}

func TestCreateRefusals(t *testing.T) {
	prepare(t)
	doer := load(t, 2)
	before := rows(t)
	public, empty, internal := "public", "", snippet_model.Internal
	ok := CreateOptions{Title: "t", Content: "c"}
	with := func(f func(*CreateOptions)) CreateOptions {
		o := ok
		f(&o)
		return o
	}
	for name, c := range map[string]struct {
		opts CreateOptions
		want error
	}{
		"public":           {with(func(o *CreateOptions) { o.Visibility = &public }), ErrVisibilityLevel},
		"empty":            {with(func(o *CreateOptions) { o.Visibility = &empty }), ErrVisibilityLevel},
		"no title":         {with(func(o *CreateOptions) { o.Title = "  " }), ErrFields},
		"long description": {with(func(o *CreateOptions) { o.Description = strings.Repeat("é", maxDescriptionRunes+1) }), ErrDescription},
		"long title":       {with(func(o *CreateOptions) { o.Title = strings.Repeat("a", 256) }), ErrFields},
		"no content":       {with(func(o *CreateOptions) { o.Content = " \n" }), ErrFields},
		"dot dot":          {with(func(o *CreateOptions) { o.FileName = "../x" }), ErrFileName},
		"slash":            {with(func(o *CreateOptions) { o.FileName = "a/b" }), ErrFileName},
		"dot":              {with(func(o *CreateOptions) { o.FileName = "." }), ErrFileName},
		"git":              {with(func(o *CreateOptions) { o.FileName = ".GIT" }), ErrFileName},
	} {
		_, err := Create(t.Context(), doer, c.opts)
		assert.ErrorIs(t, err, c.want, name)
	}
	defer test.MockVariableValue(&setting.Repository.ForcePrivate, true)()
	_, err := Create(t.Context(), doer, with(func(o *CreateOptions) { o.Visibility = &internal }))
	assert.ErrorIs(t, err, ErrForcePrivate)
	assert.Equal(t, before, rows(t))
	assert.NoDirExists(t, filepath.Join(setting.RepoRootPath, snippet_model.Dir), "a refused create leaves no directory")
	create(t, load(t, 1), snippet_model.Internal) // an administrator keeps every level
}

type refusal struct{}

func (refusal) Error() string             { return "limit" }
func (refusal) RefusalStatus() int        { return 429 }
func (refusal) RetryAfterSeconds() string { return "1" }

func TestCreateCounted(t *testing.T) {
	prepare(t)
	doer := load(t, 2)
	src := create(t, doer, snippet_model.Private)
	var counted []string
	var answer error
	slithub_limit.SetCounter(func(_ context.Context, userID int64, actions ...string) error {
		assert.Equal(t, doer.ID, userID)
		counted = append(counted, actions...)
		return answer
	})
	defer slithub_limit.SetCounter(nil)
	create(t, doer, snippet_model.Private)
	_, err := Fork(t.Context(), doer, src)
	require.NoError(t, err)
	want := []string{slithub_limit.ActionContentCreate, slithub_limit.ActionContentHour}
	assert.Equal(t, append(want, want...), counted)

	before := rows(t)
	answer = refusal{}
	_, err = Create(t.Context(), doer, CreateOptions{Title: "t", Content: "c"})
	_, isRefusal := slithub_limit.AsRefusal(err)
	assert.True(t, isRefusal)
	_, err = Fork(t.Context(), doer, src)
	_, isRefusal = slithub_limit.AsRefusal(err)
	assert.True(t, isRefusal)
	assert.Equal(t, before, rows(t))
}

// pushTree replaces the branch of s by one commit holding the given ls-tree input.
func pushTree(t *testing.T, s *snippet_model.Snippet, entries string) {
	repo := snippet_model.StorageRepo(s.ID)
	tree, _, err := gitcmd.NewCommand("mktree", "--missing").WithRepo(repo).WithStdinBytes([]byte(entries)).RunStdString(t.Context())
	require.NoError(t, err)
	env := append(os.Environ(), "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com")
	commit, _, err := gitcmd.NewCommand("commit-tree", "-m", "tree").AddDynamicArguments(strings.TrimSpace(tree)).WithRepo(repo).WithEnv(env).RunStdString(t.Context())
	require.NoError(t, err)
	gitOut(t, s, gitcmd.NewCommand("update-ref", "refs/heads/main").AddDynamicArguments(strings.TrimSpace(commit)))
}

func blob(t *testing.T, s *snippet_model.Snippet, content string) string {
	out, _, err := gitcmd.NewCommand("hash-object", "-w", "--stdin").WithRepo(snippet_model.StorageRepo(s.ID)).
		WithStdinBytes([]byte(content)).RunStdString(t.Context())
	require.NoError(t, err)
	return strings.TrimSpace(out)
}

func TestFilesUntrusted(t *testing.T) {
	prepare(t)
	doer := load(t, 2)
	s := create(t, doer, snippet_model.Private)
	big, bin, small := blob(t, s, strings.Repeat("a", maxShownBytes+1)), blob(t, s, "a\x00b"), blob(t, s, "x")
	entries := fmt.Sprintf("100644 blob %s\t000-big\n100644 blob %s\t001-bin\n160000 commit %s\t002-link\n", big, bin, strings.Repeat("1", 40))
	for i := range 148 {
		entries += fmt.Sprintf("100644 blob %s\tf%03d\n", small, i)
	}
	pushTree(t, s, entries)
	files, more, _, err := Files(t.Context(), doer, s)
	require.NoError(t, err)
	require.Len(t, files, maxShownFiles)
	assert.Equal(t, 50, more)
	assert.Equal(t, File{Path: "000-big", TooLarge: true}, *files[0])
	assert.Equal(t, File{Path: "001-bin", Binary: true}, *files[1])
	assert.Equal(t, "f000", files[2].Path)
}

func TestHistoryAndDiff(t *testing.T) {
	prepare(t)
	doer := load(t, 2)
	s := create(t, doer, snippet_model.Private)
	commits, total, err := History(t.Context(), doer, s, 1)
	require.NoError(t, err)
	require.EqualValues(t, 1, total)
	assert.Equal(t, "Create snippet", commits[0].Subject)
	diff, err := CommitDiff(t.Context(), doer, s, commits[0].ID)
	require.NoError(t, err)
	assert.Contains(t, diff, "+first line")
	for _, id := range []string{blob(t, s, "x"), "--all", "HEAD", strings.Repeat("0", 40)} {
		_, err = CommitDiff(t.Context(), doer, s, id)
		assert.ErrorIs(t, err, ErrNotFound, id)
	}
}

func TestDiffCapped(t *testing.T) {
	prepare(t)
	doer := load(t, 2)
	s := create(t, doer, snippet_model.Private)
	half := blob(t, s, strings.Repeat("line\n", maxShownBytes/10)) // under the big-file limit; ten pass the diff cap
	var entries strings.Builder
	for i := range 10 {
		fmt.Fprintf(&entries, "100644 blob %s\tf%d\n", half, i)
	}
	pushTree(t, s, entries.String())
	commits, _, err := History(t.Context(), doer, s, 1)
	require.NoError(t, err)
	diff, err := CommitDiff(t.Context(), doer, s, commits[0].ID)
	require.NoError(t, err)
	assert.Len(t, diff, maxDiffBytes+len(diffTruncated))
	assert.True(t, strings.HasSuffix(diff, "Diff truncated"))
}

// commitDiffOf stores a raw commit object and returns its diff.
func commitDiffOf(t *testing.T, doer *user_model.User, s *snippet_model.Snippet, tree string, parents ...string) string {
	raw := "tree " + tree + "\n"
	for _, p := range parents {
		raw += "parent " + p + "\n"
	}
	raw += "author a <a@example.com> 1 +0000\ncommitter a <a@example.com> 1 +0000\n\nm\n"
	id, _, runErr := gitcmd.NewCommand("hash-object", "-t", "commit", "-w", "--stdin").WithRepo(snippet_model.StorageRepo(s.ID)).
		WithStdinBytes([]byte(raw)).RunStdString(t.Context())
	require.NoError(t, runErr)
	diff, err := CommitDiff(t.Context(), doer, s, strings.TrimSpace(id))
	require.NoError(t, err)
	return diff
}

// A pushed commit may name one parent any number of times.
func TestDiffManyParents(t *testing.T) {
	prepare(t)
	doer := load(t, 2)
	s := create(t, doer, snippet_model.Private)
	head := gitOut(t, s, gitcmd.NewCommand("rev-parse", mainRef))
	tree := gitOut(t, s, gitcmd.NewCommand("rev-parse", mainRef+"^{tree}"))
	for _, n := range []int{maxDiffParents + 1, 1000} {
		assert.Equal(t, diffTruncated, commitDiffOf(t, doer, s, tree, slices.Repeat([]string{head}, n)...), n)
	}
	assert.NotEqual(t, diffTruncated, commitDiffOf(t, doer, s, tree, slices.Repeat([]string{head}, maxDiffParents)...))
}

// A file over maxShownBytes is never diffed as text, whatever the pushed attributes say; a merge is diffed
// against its first parent.
func TestDiffBigFileAndMerge(t *testing.T) {
	prepare(t)
	doer := load(t, 2)
	s := create(t, doer, snippet_model.Private)
	attrs := blob(t, s, "* diff\n")
	commit := func(content string) (id, tree string) {
		pushTree(t, s, fmt.Sprintf("100644 blob %s\t.gitattributes\n100644 blob %s\tbig\n", attrs, blob(t, s, content)))
		return gitOut(t, s, gitcmd.NewCommand("rev-parse", mainRef)), gitOut(t, s, gitcmd.NewCommand("rev-parse", mainRef+"^{tree}"))
	}
	first, _ := commit(strings.Repeat("a\n", maxShownBytes))
	_, second := commit(strings.Repeat("b\n", maxShownBytes))
	diff := commitDiffOf(t, doer, s, second, first)
	assert.Contains(t, diff, "Binary files a/big and b/big differ")

	left, _ := commit("left\n")
	right, _ := commit("right\n")
	_, merged := commit("merged\n")
	diff = commitDiffOf(t, doer, s, merged, left, right, first)
	assert.Contains(t, diff, "diff --git a/big b/big")
	assert.Contains(t, diff, "-left")
	assert.NotContains(t, diff, "-right")
	assert.NotContains(t, diff, "diff --cc")
}

// git show loads an added, deleted or symlinked blob whole: none over maxDiffBlobBytes is diffed.
func TestDiffHugeBlob(t *testing.T) {
	prepare(t)
	doer := load(t, 2)
	s := create(t, doer, snippet_model.Private)
	small := blob(t, s, "x")
	huge := blob(t, s, strings.Repeat("a", maxDiffBlobBytes+1))
	commit := func(entries string) (id, tree string) {
		pushTree(t, s, entries)
		return gitOut(t, s, gitcmd.NewCommand("rev-parse", mainRef)), gitOut(t, s, gitcmd.NewCommand("rev-parse", mainRef+"^{tree}"))
	}
	var many strings.Builder
	for i := range maxShownFiles + 1 {
		fmt.Fprintf(&many, "100644 blob %s\tf%03d\n", small, i)
	}
	plain, plainTree := commit(many.String())
	added, addedTree := commit(many.String() + "100644 blob " + huge + "\tz\n")
	_, linkTree := commit("120000 blob " + huge + "\tlink\n")

	for name, c := range map[string]struct{ tree, parent string }{
		"added after the shown files": {addedTree, plain},
		"deleted":                     {plainTree, added},
		"symlink":                     {linkTree, plain},
	} {
		assert.Equal(t, diffTruncated, commitDiffOf(t, doer, s, c.tree, c.parent), name)
	}
	// only the first parent is compared
	assert.NotEqual(t, diffTruncated, commitDiffOf(t, doer, s, plainTree, plain, added))

	big := strings.Repeat("a\n", maxShownBytes)
	old, _ := commit("100644 blob " + blob(t, s, big) + "\told\n")
	_, renamed := commit("100644 blob " + blob(t, s, big+"b\n") + "\tnew\n")
	diff := commitDiffOf(t, doer, s, renamed, old)
	assert.Contains(t, diff, "Binary files /dev/null and b/new differ")
	assert.Contains(t, diff, "Binary files a/old and /dev/null differ")
	assert.NotContains(t, diff, "@@")
	assert.NotContains(t, diff, "rename from")
}

// A pushed .mailmap or commit message of any size is not loaded by the Git child of a page.
func TestHugeCommitAndMailmap(t *testing.T) {
	prepare(t)
	doer := load(t, 2)
	over := strings.Repeat("a", 65<<20) // above GIT_ALLOC_LIMIT

	s := create(t, doer, snippet_model.Private)
	first := gitOut(t, s, gitcmd.NewCommand("rev-parse", mainRef))
	pushTree(t, s, "100644 blob "+blob(t, s, over)+"\t.mailmap\n")
	commits, total, err := History(t.Context(), doer, s, 1)
	require.NoError(t, err)
	assert.Len(t, commits, 1)
	assert.EqualValues(t, 1, total)
	diff, err := CommitDiff(t.Context(), doer, s, first) // neither its tree nor a parent's holds the big file
	require.NoError(t, err)
	assert.Contains(t, diff, "+++ b/")

	s = create(t, doer, snippet_model.Private)
	raw := "tree " + gitOut(t, s, gitcmd.NewCommand("rev-parse", mainRef+"^{tree}")) +
		"\nauthor a <a@example.com> 1 +0000\ncommitter a <a@example.com> 1 +0000\n\n" + over + "\n"
	id, _, runErr := gitcmd.NewCommand("hash-object", "-t", "commit", "-w", "--stdin").WithRepo(snippet_model.StorageRepo(s.ID)).
		WithStdinBytes([]byte(raw)).RunStdString(t.Context())
	require.NoError(t, runErr)
	id = strings.TrimSpace(id)
	gitOut(t, s, gitcmd.NewCommand("update-ref").AddDynamicArguments(mainRef, id))
	_, _, err = History(t.Context(), doer, s, 1)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNotFound)
	_, err = CommitDiff(t.Context(), doer, s, id)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNotFound)
}

// log keeps every parent it parses: the history page reads only its own commits, under a lower limit.
func TestHistoryBigParent(t *testing.T) {
	prepare(t)
	defer test.MockVariableValue(&setting.Git.CommitsRangeSize, 1)()
	doer := load(t, 2)
	s := create(t, doer, snippet_model.Private)
	tree := gitOut(t, s, gitcmd.NewCommand("rev-parse", mainRef+"^{tree}"))
	root := writeCommit(t, s, commitText(tree, strings.Repeat("a", 5<<20)))
	child := writeCommit(t, s, "tree "+tree+"\nparent "+root+"\nauthor a <a@example.com> 2 +0000\ncommitter a <a@example.com> 2 +0000\n\nsmall\n")
	gitOut(t, s, gitcmd.NewCommand("update-ref").AddDynamicArguments(mainRef, child))

	commits, total, err := History(t.Context(), doer, s, 1)
	require.NoError(t, err)
	require.Len(t, commits, 1)
	assert.Equal(t, child, commits[0].ID)
	assert.EqualValues(t, 2, total)
	_, _, err = History(t.Context(), doer, s, 2)
	require.Error(t, err)
	commits, total, err = History(t.Context(), doer, s, 3) // past the end: not the log of HEAD
	require.NoError(t, err)
	assert.Empty(t, commits)
	assert.EqualValues(t, 2, total)
}

// Each commit is under every allocation limit; their sum is not under maxCommitBytes.
func TestHistoryCommitSum(t *testing.T) {
	prepare(t)
	defer test.MockVariableValue(&setting.Git.CommitsRangeSize, 1)()
	doer := load(t, 2)
	s := create(t, doer, snippet_model.Private)
	tree := gitOut(t, s, gitcmd.NewCommand("rev-parse", mainRef+"^{tree}"))
	message := strings.Repeat("a", 55<<20)
	head := writeCommit(t, s, commitText(tree, message))
	child := func(message string) string {
		return writeCommit(t, s, "tree "+tree+"\nparent "+head+"\nauthor a <a@example.com> 2 +0000\ncommitter a <a@example.com> 2 +0000\n\n"+message+"\n")
	}
	for range 4 {
		head = child(message)
	}
	gitOut(t, s, gitcmd.NewCommand("update-ref").AddDynamicArguments(mainRef, child("small")))

	_, _, err := History(t.Context(), doer, s, 1)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNotFound)
}

// The diff of a merge with too many parents is refused without parsing any parent.
func TestDiffUnparsedParents(t *testing.T) {
	prepare(t)
	doer := load(t, 2)
	s := create(t, doer, snippet_model.Private)
	tree := gitOut(t, s, gitcmd.NewCommand("rev-parse", mainRef+"^{tree}"))
	parents := []string{writeCommit(t, s, commitText(tree, strings.Repeat("a", 65<<20)))} // above GIT_ALLOC_LIMIT
	for i := range maxDiffParents {
		parents = append(parents, writeCommit(t, s, commitText(tree, strconv.Itoa(i))))
	}
	merge := writeCommit(t, s, commitText(tree+"\nparent "+strings.Join(parents, "\nparent "), "merge"))

	diff, err := CommitDiff(t.Context(), doer, s, merge)
	require.NoError(t, err)
	assert.Equal(t, diffTruncated, diff)
}

func commitText(tree, message string) string {
	return "tree " + tree + "\nauthor a <a@example.com> 1 +0000\ncommitter a <a@example.com> 1 +0000\n\n" + message + "\n"
}

func writeCommit(t *testing.T, s *snippet_model.Snippet, raw string) string {
	id, _, err := gitcmd.NewCommand("hash-object", "-t", "commit", "-w", "--stdin").WithRepo(snippet_model.StorageRepo(s.ID)).
		WithStdinBytes([]byte(raw)).RunStdString(t.Context())
	require.NoError(t, err)
	return strings.TrimSpace(id)
}

// A small file pushed as a delta on a big blob: ls-tree reports the small size, Git loads the whole base.
func TestFilesDeltaOnHugeBase(t *testing.T) {
	prepare(t)
	doer := load(t, 2)
	s := create(t, doer, snippet_model.Private)

	base := make([]byte, 65<<20) // above GIT_ALLOC_LIMIT
	baseID := sha1.Sum(append(fmt.Appendf(nil, "blob %d\x00", len(base)), base...))
	const size = 100
	delta := binary.AppendUvarint(binary.AppendUvarint(nil, uint64(len(base))), size)
	delta = append(delta, 0x90, size) // copy size bytes from offset 0 of the base

	pack := bytes.NewBufferString("PACK\x00\x00\x00\x02\x00\x00\x00\x02")
	object := func(kind byte, ref, data []byte) {
		n := len(data)
		b := kind<<4 | byte(n&0x0f)
		for n >>= 4; n > 0; n >>= 7 {
			pack.WriteByte(b | 0x80)
			b = byte(n & 0x7f)
		}
		pack.WriteByte(b)
		pack.Write(ref)
		z := zlib.NewWriter(pack)
		_, err := z.Write(data)
		require.NoError(t, err)
		require.NoError(t, z.Close())
	}
	object(3, nil, base)        // OBJ_BLOB
	object(7, baseID[:], delta) // OBJ_REF_DELTA
	sum := sha1.Sum(pack.Bytes())
	pack.Write(sum[:])
	_, _, runErr := gitcmd.NewCommand("index-pack", "--stdin").WithRepo(snippet_model.StorageRepo(s.ID)).
		WithStdinBytes(pack.Bytes()).RunStdString(t.Context())
	require.NoError(t, runErr)
	small := fmt.Sprintf("%x", sha1.Sum(append(fmt.Appendf(nil, "blob %d\x00", size), base[:size]...)))
	pushTree(t, s, "100644 blob "+small+"\tsmall\n")

	_, _, _, err := Files(t.Context(), doer, s)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNotFound)
}

func TestCommitDiffAmbiguousID(t *testing.T) {
	prepare(t)
	doer := load(t, 2)
	s := create(t, doer, snippet_model.Private)
	tree := gitOut(t, s, gitcmd.NewCommand("rev-parse", mainRef+"^{tree}"))

	// two commits with one 7-digit prefix: about 2^14 tries
	seen := map[string]string{}
	var first, second, prefix string
	for i := 0; second == ""; i++ {
		raw := commitText(tree, strconv.Itoa(i))
		prefix = fmt.Sprintf("%x", sha1.Sum(fmt.Appendf(nil, "commit %d\x00%s", len(raw), raw)))[:7]
		if other, ok := seen[prefix]; ok {
			first, second = other, raw
		}
		seen[prefix] = raw
	}
	id := writeCommit(t, s, first)
	diff, err := CommitDiff(t.Context(), doer, s, prefix) // unique so far
	require.NoError(t, err)
	assert.Contains(t, diff, "+++ b/")
	require.True(t, strings.HasPrefix(id, prefix))
	require.True(t, strings.HasPrefix(writeCommit(t, s, second), prefix))

	_, err = CommitDiff(t.Context(), doer, s, prefix)
	assert.ErrorIs(t, err, ErrNotFound)
	_, stderr, err := resolveCommit(t.Context(), snippet_model.StorageRepo(s.ID), prefix)
	assert.ErrorIs(t, err, ErrNotFound)
	assert.Empty(t, stderr)
}

func TestReadPathsCheckCanRead(t *testing.T) {
	prepare(t)
	owner := load(t, 2)
	s := create(t, owner, snippet_model.Private)
	before := rows(t)
	sha := gitOut(t, s, gitcmd.NewCommand("rev-parse", "refs/heads/main"))
	for _, doer := range []*user_model.User{load(t, 4), load(t, 1), nil} {
		files, _, _, err := Files(t.Context(), doer, s)
		assert.ErrorIs(t, err, ErrNotFound)
		assert.Empty(t, files)
		commits, _, err := History(t.Context(), doer, s, 1)
		assert.ErrorIs(t, err, ErrNotFound)
		assert.Empty(t, commits)
		diff, err := CommitDiff(t.Context(), doer, s, sha)
		assert.ErrorIs(t, err, ErrNotFound)
		assert.Empty(t, diff)
		_, err = Fork(t.Context(), doer, s)
		assert.ErrorIs(t, err, ErrNotFound)
		_, _, err = Get(t.Context(), doer, s.Slug)
		assert.ErrorIs(t, err, ErrNotFound)
	}
	assert.Equal(t, before, rows(t))
	_, _, err := Get(t.Context(), owner, s.Slug)
	require.NoError(t, err)
}

func TestFork(t *testing.T) {
	prepare(t)
	owner, forker := load(t, 2), load(t, 4)
	src := create(t, owner, snippet_model.Internal)
	fork, err := Fork(t.Context(), forker, src)
	require.NoError(t, err)
	assert.Equal(t, forker.ID, fork.OwnerID)
	assert.Equal(t, snippet_model.Private, fork.Visibility)
	assert.False(t, fork.WasListed)
	assert.True(t, src.WasListed)
	assert.Equal(t, src.ID, fork.ForkID)
	assert.Equal(t, src.Title, fork.Title)
	assert.Equal(t, src.Description, fork.Description)
	assertReceiveSettings(t, fork)
	log := func() *gitcmd.Command { return gitcmd.NewCommand("log", "--format=%H", "refs/heads/main") }
	assert.Equal(t, gitOut(t, src, log()), gitOut(t, fork, log()))
	assert.NotEqual(t, gitrepo.RepoLocalPath(snippet_model.StorageRepo(src.ID)), gitrepo.RepoLocalPath(snippet_model.StorageRepo(fork.ID)))
	head := gitOut(t, src, gitcmd.NewCommand("rev-parse", "refs/heads/main"))
	pushTree(t, fork, "")
	assert.Equal(t, head, gitOut(t, src, gitcmd.NewCommand("rev-parse", "refs/heads/main")))
}

func visibilityEvents(t *testing.T) int64 {
	n, err := db.GetEngine(t.Context()).Table("audit_event").Where("action = ?", string(ActionVisibilityUpdate)).Count()
	require.NoError(t, err)
	return n
}

func TestChangeVisibility(t *testing.T) {
	prepare(t)
	defer registry.Replace(nil)
	for _, owner := range []*user_model.User{load(t, 2), load(t, 1)} {
		change := func(s *snippet_model.Snippet, level string) error {
			return ChangeVisibility(t.Context(), owner, s, level)
		}
		setSwitch(false)
		never := create(t, owner, snippet_model.Private)
		require.NoError(t, change(never, snippet_model.Unlisted))
		require.NoError(t, change(never, snippet_model.Private))

		s := create(t, owner, snippet_model.Unlisted)
		require.NoError(t, change(s, snippet_model.Internal))
		assert.ErrorIs(t, change(s, snippet_model.Unlisted), ErrUnlistListed)
		require.NoError(t, change(s, snippet_model.Private))
		assert.ErrorIs(t, change(s, snippet_model.Unlisted), ErrUnlistListed)
		assert.True(t, s.WasListed)

		setSwitch(true)
		require.NoError(t, change(s, snippet_model.Unlisted))
		setSwitch(false)
		n := visibilityEvents(t)
		require.NoError(t, change(s, snippet_model.Unlisted), "no-op")
		assert.Equal(t, n, visibilityEvents(t))
		require.NoError(t, change(s, snippet_model.Internal))
		assert.Equal(t, n+1, visibilityEvents(t))
		assert.ErrorIs(t, change(s, "public"), ErrVisibilityLevel)
	}
	owner := load(t, 2)
	s := create(t, owner, snippet_model.Internal)
	assert.ErrorIs(t, ChangeVisibility(t.Context(), load(t, 1), s, snippet_model.Private), ErrNotFound)

	var event audit_model.Event
	require.NoError(t, ChangeVisibility(t.Context(), owner, s, snippet_model.Private))
	has, err := db.GetEngine(t.Context()).Where("action = ?", string(ActionVisibilityUpdate)).Desc("id").Get(&event)
	require.NoError(t, err)
	require.True(t, has)
	for _, part := range []string{`"before":"internal"`, `"after":"private"`, s.Slug} {
		assert.Contains(t, event.Metadata, part)
	}
}

// A level that becomes restricted is kept; only a change is checked (RS-7).
func TestRestrictionKeepsStoredLevel(t *testing.T) {
	prepare(t)
	owner := load(t, 2)
	s := create(t, owner, snippet_model.Internal)
	defer test.MockVariableValue(&setting.Repository.ForcePrivate, true)()
	require.NoError(t, ChangeVisibility(t.Context(), owner, s, snippet_model.Internal))
	assert.Equal(t, snippet_model.Internal, s.Visibility)
	assert.Equal(t, []string{snippet_model.Private, snippet_model.Internal}, VisibilityTargets(owner, s))
	assert.ErrorIs(t, ChangeVisibility(t.Context(), owner, s, snippet_model.Unlisted), ErrForcePrivate)
}

func TestEffectiveDefault(t *testing.T) {
	defer registry.Replace(nil)
	user, admin := &user_model.User{ID: 2}, &user_model.User{ID: 1, IsAdmin: true}
	assert.Equal(t, snippet_model.Private, EffectiveDefault(user))
	registry.Replace([]registry.Value{{Key: registry.KeySnippetsDefaultVisibility, ScopeKind: registry.ScopeInstance, Value: "internal"}})
	assert.Equal(t, snippet_model.Internal, EffectiveDefault(user))
	defer test.MockVariableValue(&setting.Repository.ForcePrivate, true)()
	assert.Equal(t, snippet_model.Private, EffectiveDefault(user))
	assert.Equal(t, snippet_model.Internal, EffectiveDefault(admin))
}

func TestGitAccess(t *testing.T) {
	prepare(t)
	owner, other := load(t, 2), load(t, 4)
	s := create(t, owner, snippet_model.Unlisted)
	private := create(t, owner, snippet_model.Private)
	scope := func(v string) *auth_model.AccessTokenScope { return new(auth_model.AccessTokenScope(v)) }
	disabled := *other
	disabled.IsActive = false
	tf := load(t, 24) // enrolled in two-factor authentication
	for name, c := range map[string]struct {
		doer     *user_model.User
		scope    *auth_model.AccessTokenScope
		password bool
		s        *snippet_model.Snippet
		push     bool
		want     error
	}{
		"no doer":              {nil, nil, false, s, false, ErrUnauthorized},
		"public only":          {owner, scope("public-only,read:repository"), false, s, false, ErrTokenScope},
		"no scope pull":        {owner, scope("read:user"), false, s, false, ErrTokenScope},
		"no scope push":        {owner, scope("read:user"), false, s, true, ErrTokenScope},
		"read pull":            {owner, scope("read:repository"), false, s, false, nil},
		"read push":            {owner, scope("read:repository"), false, s, true, ErrTokenScope},
		"two-factor password":  {tf, nil, true, s, false, ErrTwoFactorPassword},
		"two-factor session":   {tf, nil, false, s, false, nil},
		"disabled":             {&disabled, nil, false, s, false, ErrAccountDisabled},
		"unreadable":           {other, nil, false, private, false, ErrNotFound},
		"unknown":              {other, nil, false, nil, false, ErrNotFound},
		"reader pull":          {other, nil, false, s, false, nil},
		"owner push":           {owner, scope("write:repository"), false, private, true, nil},
		"password without 2fa": {owner, nil, true, s, false, nil},
	} {
		err := GitAccess(t.Context(), c.doer, c.scope, c.password, c.s, c.push)
		if c.want == nil {
			assert.NoError(t, err, name)
		} else {
			assert.ErrorIs(t, err, c.want, name)
		}
	}
	var refused *Refused
	err := GitAccess(t.Context(), owner, scope("bogus"), false, s, false)
	require.Error(t, err)
	assert.False(t, errors.As(err, &refused), "a scope parse error is not a refusal: 500")

	lookup := errors.New("db down")
	defer test.MockVariableValue(&getTwoFactor, func(context.Context, int64) (*auth_model.TwoFactor, error) { return nil, lookup })()
	err = GitAccess(t.Context(), owner, nil, true, s, false)
	assert.ErrorIs(t, err, lookup)
	assert.False(t, errors.As(err, &refused), "a two-factor lookup error is not a refusal: 500")

	assert.ErrorIs(t, CheckPush(other, s), ErrOwnerOnly)
	assert.NoError(t, CheckPush(owner, s))
}

func TestDeleteOwnerSnippets(t *testing.T) {
	prepare(t)
	owner, other := load(t, 2), load(t, 4)
	s := create(t, owner, snippet_model.Internal)
	fork, err := Fork(t.Context(), other, s)
	require.NoError(t, err)
	ids, err := snippet_model.DeleteByOwner(t.Context(), owner.ID)
	require.NoError(t, err)
	snippet_model.RemoveRepos(t.Context(), ids)
	_, err = snippet_model.GetByID(t.Context(), s.ID)
	assert.ErrorIs(t, err, util.ErrNotExist)
	assert.NoDirExists(t, gitrepo.RepoLocalPath(snippet_model.StorageRepo(s.ID)))
	assert.DirExists(t, gitrepo.RepoLocalPath(snippet_model.StorageRepo(fork.ID)))
}

// nestedTree stores levels of trees with ten entries each and returns the ls-tree input of the top one: 10^(levels+1)
// files in a few objects.
func nestedTree(t *testing.T, s *snippet_model.Snippet, levels int, mode, kind, id string) string {
	for level := 0; ; level++ {
		var entries strings.Builder
		for i := range 10 {
			fmt.Fprintf(&entries, "%s %s %s\te%d\n", mode, kind, id, i)
		}
		if level == levels {
			return entries.String()
		}
		out, _, err := gitcmd.NewCommand("mktree", "--missing").WithRepo(snippet_model.StorageRepo(s.ID)).
			WithStdinBytes([]byte(entries.String())).RunStdString(t.Context())
		require.NoError(t, err)
		mode, kind, id = "040000", "tree", strings.TrimSpace(out)
	}
}

// Ten trees name 10^10 files (or gitlinks): the page and the diff must not walk them.
func TestNestedTreeBomb(t *testing.T) {
	prepare(t)
	doer := load(t, 2)
	s := create(t, doer, snippet_model.Private)
	for _, c := range []struct {
		mode, kind, id string
		shown, more    int
	}{
		{"100644", "blob", blob(t, s, "x"), maxShownFiles, maxCountedEntries - maxShownFiles},
		{"160000", "commit", strings.Repeat("1", 40), 0, 0},
	} {
		pushTree(t, s, nestedTree(t, s, 9, c.mode, c.kind, c.id))
		start := time.Now()
		files, more, _, err := Files(t.Context(), doer, s)
		require.NoError(t, err)
		assert.Len(t, files, c.shown)
		assert.Equal(t, c.more, more)
		commits, _, err := History(t.Context(), doer, s, 1)
		require.NoError(t, err)
		_, _, capped, err := Files(t.Context(), doer, s)
		require.NoError(t, err)
		assert.True(t, capped)
		diff, err := CommitDiff(t.Context(), doer, s, commits[0].ID)
		require.NoError(t, err)
		assert.Equal(t, diffTruncated, diff)
		assert.Less(t, time.Since(start), snippetGitTimeout)
	}
}

func TestLongPathsAndFields(t *testing.T) {
	prepare(t)
	doer := load(t, 2)
	s := create(t, doer, snippet_model.Private)
	small := blob(t, s, "x")
	long := strings.Repeat("p", maxPathBytes+treeMetaBytes*2)
	pushTree(t, s, fmt.Sprintf("100644 blob %s\ta\n100644 blob %s\t%s\n100644 blob %s\tz\n", small, small, long, small))
	files, more, _, err := Files(t.Context(), doer, s)
	require.NoError(t, err)
	require.Len(t, files, 2)
	assert.Equal(t, "z", files[1].Path)
	assert.Equal(t, 1, more)

	repo := snippet_model.StorageRepo(s.ID)
	tree := gitOut(t, s, gitcmd.NewCommand("rev-parse", "refs/heads/main^{tree}"))
	env := append(os.Environ(), "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com")
	message := strings.Repeat("é", 1<<20)
	commit, _, err := gitcmd.NewCommand("commit-tree", "-F", "-").AddDynamicArguments(tree).WithRepo(repo).WithEnv(env).
		WithStdinBytes([]byte(message)).RunStdString(t.Context())
	require.NoError(t, err)
	gitOut(t, s, gitcmd.NewCommand("update-ref", "refs/heads/main").AddDynamicArguments(strings.TrimSpace(commit)))
	commits, total, err := History(t.Context(), doer, s, 1)
	require.NoError(t, err)
	require.Len(t, commits, 1)
	assert.EqualValues(t, 1, total)
	assert.Equal(t, "a", commits[0].Author)
	assert.LessOrEqual(t, len(commits[0].Subject), maxFieldBytes)
	assert.True(t, strings.HasPrefix(message, commits[0].Subject))
}

func TestSnippetMaxSize(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer registry.Replace(nil)
	limit := func(mib int64) {
		registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySnippetsMaxSizeMB, Value: mib}})
	}
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	create := func(n int) (*snippet_model.Snippet, error) {
		level := snippet_model.Private
		return Create(t.Context(), doer, CreateOptions{Title: "size", Content: strings.Repeat("a", n), Visibility: &level})
	}

	limit(1)
	s, err := create(1<<20 + 1)
	assert.Nil(t, s)
	var refused *Refused
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, 422, refused.Status)
	assert.Equal(t, "snippet: rule max_size: a snippet has at most 1 MiB (snippets.max_size_mb)", refused.Text)
	unittest.AssertNotExistsBean(t, &snippet_model.Snippet{Title: "size"})

	s, err = create(1 << 20)
	require.NoError(t, err)
	room, err := PushLimit(s)
	require.NoError(t, err)
	n, err := strconv.Atoi(room)
	require.NoError(t, err)
	assert.Greater(t, n, 900<<10, "the stored content is compressed")
	assert.Less(t, n, 1<<20)

	limit(0)
	_, err = create(1<<20 + 1)
	require.NoError(t, err)
	room, err = PushLimit(s)
	require.NoError(t, err)
	assert.Equal(t, "0", room)

	// a full snippet: its folder is over the limit
	noise := make([]byte, 2<<20)
	_, err = rand.Read(noise)
	require.NoError(t, err)
	full, err := create(1)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(gitrepo.RepoLocalPath(snippet_model.StorageRepo(full.ID)), "noise"), noise, 0o600))
	limit(1)
	room, err = PushLimit(full)
	require.NoError(t, err)
	assert.Equal(t, "1", room)
}
