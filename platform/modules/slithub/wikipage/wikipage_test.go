// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package wikipage

import (
	"io"
	"slices"
	"strings"
	"testing"

	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	git.RunGitTests(m)
}

// testRepo is a bare repository whose index is staged and committed like the temporary clone of a wiki save.
type testRepo struct {
	t    *testing.T
	repo *git.Repository
	head string
}

func newRepo(t *testing.T) *testRepo {
	dir := t.TempDir()
	require.NoError(t, git.InitRepositoryLocal(t.Context(), dir, true, "sha1"))
	repo, err := git.OpenRepositoryLocal(t.Context(), dir)
	require.NoError(t, err)
	t.Cleanup(func() { repo.Close() })
	return &testRepo{t: t, repo: repo}
}

func (r *testRepo) commitTree(tree *git.Tree) {
	sig := &git.Signature{Name: "t", Email: "t@e.test"}
	opts := git.CommitTreeOpts{Message: "c", NoGPGSign: true}
	if r.head != "" {
		opts.Parents = []string{r.head}
	}
	id, err := r.repo.CommitTree(r.t.Context(), sig, sig, tree, opts)
	require.NoError(r.t, err)
	r.head = id.String()
	require.NoError(r.t, gitcmd.NewCommand("update-ref", "refs/heads/main").AddDynamicArguments(r.head).WithRepo(r.repo).Run(r.t.Context()))
}

func (r *testRepo) stage(plan SavePlan) []Step {
	steps, err := StageSave(r.t.Context(), r.repo, plan)
	require.NoError(r.t, err)
	for _, s := range steps {
		r.commitTree(s.Tree)
	}
	return steps
}

func (r *testRepo) add(files ...string) {
	for _, f := range files {
		r.stage(SavePlan{NewPath: f, Content: []byte("content of " + f)})
	}
}

func (r *testRepo) commit() *git.Commit {
	c, err := r.repo.GetBranchCommit(r.t.Context(), "main")
	require.NoError(r.t, err)
	return c
}

func (r *testRepo) read(tree, path string) string {
	out, _, err := gitcmd.NewCommand("show").AddDynamicArguments(tree + ":" + path).WithRepo(r.repo).RunStdString(r.t.Context())
	if err != nil {
		return "<missing>"
	}
	return out
}

func TestTitleToWebPath(t *testing.T) {
	for title, want := range map[string]string{
		" guides / set up ": "guides/set-up", "a//b/": "a/b", "a-b/c d": "a-b.-/c-d", "a.b": "a.b", "x.git": "x.git",
		"": "unnamed", "/": "unnamed", "x/uploads": "x/uploads", "commit": "commit",
	} {
		got, err := TitleToWebPath(title)
		require.NoError(t, err, title)
		assert.Equal(t, want, got, title)
	}
	for _, title := range []string{
		".", "..", "a/../b", ".git", "a/.GIT/b", ".hidden", "git~1", "a/GIT~1", "uploads/x", "uploads", ".slithub/x", "commit/x",
		"blob_excerpt/x", "raw/x", "raw", "a/_edit", "_new", "_pages",
	} {
		_, err := TitleToWebPath(title)
		assert.Equal(t, ErrReservedName{strings.TrimSpace(title)}, err, title)
	}
}

func TestRequestWebPath(t *testing.T) {
	assert.Equal(t, "a/b", RequestWebPath("a/b"))
	assert.Equal(t, "a%2Fb", RequestWebPath("a%2Fb"))
	assert.Equal(t, "a%2Fb", OtherSpelling("a/b"))
	assert.Equal(t, "a/b", OtherSpelling("a%2fb"))
	assert.Equal(t, "a", OtherSpelling("a"))
}

func TestFindPageOrder(t *testing.T) {
	r := newRepo(t)
	r.add("Same.rst", "Same.rdoc", "Same.org", "Same.adoc", "Same.md", "a%2Fb.md", "a/b.rst")
	find := func(web string) string {
		_, p, err := FindPage(t.Context(), r.repo, r.commit(), web)
		require.NoError(t, err)
		return p
	}
	for _, want := range []string{"Same.md", "Same.adoc", "Same.org", "Same.rdoc", "Same.rst"} {
		assert.Equal(t, want, find("Same"))
		require.NoError(t, r.repo.RemoveFilesFromIndex(t.Context(), want))
		tree, err := r.repo.WriteTree(t.Context())
		require.NoError(t, err)
		r.commitTree(tree)
	}
	assert.Empty(t, find("Same"))
	assert.Equal(t, "a%2Fb.md", find("a%2Fb"))
	assert.Equal(t, "a/b.rst", find("a/b"), "each spelling opens its own file")
	assert.Empty(t, find("a"), "a directory is no page")
}

func TestListPages(t *testing.T) {
	defer func(old []*setting.MarkupRenderer) { setting.ExternalMarkupRenderers = old }(setting.ExternalMarkupRenderers)
	setting.ExternalMarkupRenderers = []*setting.MarkupRenderer{
		{FilePatterns: []string{"*.tex"}, RenderContentMode: setting.RenderContentModeSanitized},
		{FilePatterns: []string{"*.frame"}, RenderContentMode: setting.RenderContentModeIframe},
	}
	r := newRepo(t)
	r.add("Home.md", "a%2Fb.md", "docs/x.rst", "doc.tex", "doc.frame", "n.csv", "uploads/Home/u.md", ".slithub/s.md", "_Sidebar.md",
		"_Footer.md", "50% off.md", "docs/100% x.adoc", "Home.rst",
		"%2e%2e/x.md", "a/%2e/x.md") // their addresses would hold dot segments
	names := func(list func() ([]Page, error)) []string {
		pages, err := list()
		require.NoError(t, err)
		var out []string
		for _, p := range pages {
			out = append(out, p.GitPath+"="+p.DisplayPath)
		}
		return out
	}
	assert.Equal(t, []string{"Home.md=Home", "a%2Fb.md=a/b", "doc.tex=doc", "docs/x.rst=docs/x"},
		names(func() ([]Page, error) { return ListPages(t.Context(), r.repo, r.commit()) }))
	all := names(func() ([]Page, error) { return ListAllPages(t.Context(), r.repo, r.commit()) })
	assert.True(t, slices.ContainsFunc(all, func(s string) bool { return strings.HasPrefix(s, "_Sidebar.md=") }))
}

func TestAttachmentName(t *testing.T) {
	for _, ok := range []string{"a.txt", "second file.txt", "a+b%.png", strings.Repeat("a", 255)} {
		assert.True(t, CheckAttachmentName(ok), ok)
	}
	for _, bad := range []string{"", ".", "..", ".hidden", "a/b", "../up.txt", `a\b`, "a\nb", "a\x00", strings.Repeat("a", 256)} {
		assert.False(t, CheckAttachmentName(bad), bad)
	}
}

func blobOf(path, data string) AttachmentBlob {
	return AttachmentBlob{Path: path, Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(data)), nil }}
}

func TestStageSave(t *testing.T) {
	r := newRepo(t)
	steps := r.stage(SavePlan{NewPath: "A.md", Content: []byte("one"), Attachments: []AttachmentBlob{blobOf("uploads/A/B/one.txt", "1")}})
	require.Len(t, steps, 1)
	assert.Equal(t, "1", r.read(steps[0].Tree.ID.String(), "uploads/A/B/one.txt"))

	steps = r.stage(SavePlan{OldPath: "A.md", NewPath: "d/A.md", Content: []byte("one"), Redirects: true})
	require.Len(t, steps, 1, "a pure rename is one step")
	assert.JSONEq(t, `{"A":"d/A"}`, r.read(steps[0].Tree.ID.String(), redirectsPath))

	steps = r.stage(SavePlan{OldPath: "d/A.md", NewPath: "C.md", Content: []byte("two"), Redirects: true})
	require.Len(t, steps, 2)
	assert.True(t, steps[0].Move)
	assert.False(t, steps[1].Move)
	assert.Equal(t, "one", r.read(steps[0].Tree.ID.String(), "C.md"))
	assert.JSONEq(t, `{"A":"C","d/A":"C"}`, r.read(steps[0].Tree.ID.String(), redirectsPath))
	assert.Equal(t, "two", r.read(steps[1].Tree.ID.String(), "C.md"))

	before := r.read(r.head, redirectsPath)
	steps = r.stage(SavePlan{OldPath: "C.md", NewPath: "C.adoc", Content: []byte("three"), Redirects: true})
	require.Len(t, steps, 2, "a format change keeps the history")
	assert.Equal(t, before, r.read(r.head, redirectsPath), "and leaves the record")

	r.stage(SavePlan{NewPath: "A.md", Content: []byte("new"), Redirects: true})
	assert.JSONEq(t, `{"d/A":"C"}`, r.read(r.head, redirectsPath), "a creation drops its redirect")

	r.add("foo.adoc", "uploads/P/B", "uploads/Q/B/one.txt", "old.md")
	for _, tc := range []struct {
		plan       SavePlan
		conflict   bool
		attachment bool
	}{
		{SavePlan{NewPath: "foo.adoc/bar.md"}, true, false},
		{SavePlan{NewPath: "N.md", Attachments: []AttachmentBlob{blobOf("uploads/Q/B", "x")}}, true, true},
		{SavePlan{NewPath: "N.md", Attachments: []AttachmentBlob{blobOf("uploads/P/B/two.txt", "x")}}, true, true},
		{SavePlan{OldPath: "old.md", NewPath: ".git/x.md"}, false, false},
		{SavePlan{OldPath: "old.md", NewPath: "git~1./x.md"}, false, false},
		{SavePlan{NewPath: "N.md", Attachments: []AttachmentBlob{blobOf("uploads/A/git~1", "x")}}, false, true},
	} {
		require.NoError(t, r.repo.ReadTreeToIndex(t.Context(), r.head))
		steps, err := StageSave(t.Context(), r.repo, tc.plan)
		assert.Empty(t, steps)
		var conflict ErrPathConflict
		var refused ErrPathRefused
		if tc.conflict {
			require.ErrorAs(t, err, &conflict, tc.plan.NewPath)
			assert.Equal(t, tc.attachment, conflict.Attachment)
		} else {
			require.ErrorAs(t, err, &refused, tc.plan.NewPath)
			assert.Equal(t, tc.attachment, refused.Attachment)
		}
	}
	require.NoError(t, r.repo.ReadTreeToIndex(t.Context(), r.head))
	r.stage(SavePlan{OldPath: "foo.adoc", NewPath: "foo.adoc/bar.md", Content: []byte("x")})
}

func TestRedirects(t *testing.T) {
	m := map[string]string{"a": "b", "c": "d"}
	ApplyMove(m, "b", "c")
	assert.Equal(t, map[string]string{"a": "c", "b": "c"}, m)
	ApplyCreate(m, "a")
	assert.Equal(t, map[string]string{"b": "c"}, m)
	for _, bad := range []string{"no json", `["a"]`, `{"a":1}`, "null", `{"a":"` + strings.Repeat("b", maxRedirectBytes) + `"}`} {
		assert.Empty(t, ParseRedirects([]byte(bad)))
	}
	for _, bad := range []string{"", "/x", "../x", "a//b", `a\b`, "https://x", "a:b", "a/./b", "a\n"} {
		assert.False(t, ValidTarget(bad), bad)
	}
	assert.True(t, ValidTarget("a/b c"))

	r := newRepo(t)
	r.add("Seed.md")
	r.stage(SavePlan{NewPath: redirectsPath, Content: []byte(`{"Old":"Seed","Ghost":"Missing","Up":"../Seed"}`)})
	to, ok := RedirectTarget(t.Context(), r.repo, r.commit(), "Old")
	assert.True(t, ok)
	assert.Equal(t, "Seed", to)
	for _, name := range []string{"Ghost", "Up", "Seed", "Other"} {
		_, ok := RedirectTarget(t.Context(), r.repo, r.commit(), name)
		assert.False(t, ok, name)
	}

	// a target whose address opens no page is not followed: the view would redirect to itself
	for file, key := range map[string]string{"a b.md": "a-b", "Unescaped File.md": "Unescaped-File"} {
		r.add(file)
		r.stage(SavePlan{OldPath: redirectsPath, NewPath: redirectsPath, Content: []byte(`{"` + key + `":"` + strings.TrimSuffix(file, ".md") + `"}`)})
		_, ok := RedirectTarget(t.Context(), r.repo, r.commit(), key)
		assert.False(t, ok, file)
	}

	// a browser removes a dot segment: the redirect would loop or leave the wiki
	for file, rec := range map[string][2]string{"a/..md": {"a", "a/%2E"}, "..md": {"Home", "%2E"}, "...md": {"a", "%2E%2E"}} {
		r.add(file)
		r.stage(SavePlan{OldPath: redirectsPath, NewPath: redirectsPath, Content: []byte(`{"` + rec[0] + `":"` + rec[1] + `"}`)})
		_, ok := RedirectTarget(t.Context(), r.repo, r.commit(), rec[0])
		assert.False(t, ok, file)
	}
}

func TestRedirectRecordSubmodule(t *testing.T) {
	r := newRepo(t)
	r.add("A.md")
	require.NoError(t, gitcmd.NewCommand("update-index", "--add", "--cacheinfo").AddDynamicArguments("160000,"+r.head+","+redirectsPath).WithRepo(r.repo).Run(t.Context()))
	r.stage(SavePlan{OldPath: "A.md", NewPath: "B.md", Content: []byte("content of A.md"), Redirects: true})
	to, ok := RedirectTarget(t.Context(), r.repo, r.commit(), "A")
	assert.True(t, ok)
	assert.Equal(t, "B", to)
}
