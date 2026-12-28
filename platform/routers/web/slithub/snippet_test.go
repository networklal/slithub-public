// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	snippet_model "gitea.dev/models/slithub/snippet"
	ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/session"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/test"
	"gitea.dev/modules/translation"
	"gitea.dev/modules/web/middleware"
	web_context "gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	slithub_snippet "gitea.dev/services/slithub/snippet"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newSnippet(t *testing.T, doer *user_model.User) *snippet_model.Snippet {
	level := snippet_model.Private
	s, err := slithub_snippet.Create(t.Context(), doer, slithub_snippet.CreateOptions{Title: "t", Content: "c", Visibility: &level})
	require.NoError(t, err)
	return s
}

// snippetGit calls a snippet Git handler as user 2 with a token (tokenID, scope); slug is the path parameter.
func snippetGit(t *testing.T, handler func(*web_context.Context), req, slug string, tokenID int64, scope auth_model.AccessTokenScope) *httptest.ResponseRecorder {
	ctx, resp := contexttest.MockContext(t, req)
	contexttest.LoadUser(t, ctx, 2)
	ctx.IsSigned = true
	ctx.SetPathParam("slug", slug)
	if tokenID != 0 {
		ctx.Data["ApiTokenScope"] = scope
		ctx.Data[middleware.ContextDataKeyAuthCredential] = "access-token:" + strconv.FormatInt(tokenID, 10)
	}
	ctx.Req.Header.Set("Content-Type", "application/x-git-upload-pack-request")
	if strings.Contains(req, "receive-pack") {
		ctx.Req.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	}
	ctx.Req.Body = io.NopCloser(strings.NewReader("0000"))
	handler(ctx)
	return resp
}

func TestSnippetSlugPath(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	s := newSnippet(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}))
	view := func(slug string) int {
		ctx, resp := contexttest.MockContext(t, "GET /-/snippets/x")
		contexttest.LoadUser(t, ctx, 2)
		ctx.SetPathParam("slug", slug)
		SnippetView(ctx)
		return resp.Code
	}
	refs := func(slug string) int {
		return snippetGit(t, SnippetGitInfoRefs, "GET /-/snippets/x/info/refs?service=git-upload-pack", slug, 0, "").Code
	}
	for _, slug := range []string{"5", "abc", strings.ToUpper(s.Slug), s.Slug + ".git.git"} {
		assert.Equal(t, http.StatusNotFound, view(slug), slug)
		assert.Equal(t, http.StatusNotFound, refs(slug), slug)
	}
	for _, slug := range []string{s.Slug, s.Slug + ".git"} {
		assert.Equal(t, http.StatusOK, view(slug), slug)
		assert.Equal(t, http.StatusOK, refs(slug), slug)
	}
	// only the view and the Git routes strip .git (amendment N2)
	for name, handler := range map[string]func(*web_context.Context){
		"history": SnippetHistory, "commit": SnippetCommit, "fork": SnippetFork, "visibility": SnippetVisibility,
	} {
		ctx, resp := contexttest.MockContext(t, "POST /-/snippets/x/"+name)
		contexttest.LoadUser(t, ctx, 2)
		ctx.SetPathParam("slug", s.Slug+".git")
		handler(ctx)
		assert.Equal(t, http.StatusNotFound, resp.Code, name)
	}
}

// An instance SSO enforcement refuses a password session on the snippet pages too (BR-IAM-03-007).
func TestSnippetSSO(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	s := newSnippet(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}))
	page := func(req string) int {
		ctx, resp := contexttest.MockContext(t, req, contexttest.MockContextOption{SessionStore: session.NewMockMemStore("sso")})
		contexttest.LoadUser(t, ctx, 2)
		SnippetSSO(ctx)
		if !ctx.Written() {
			return 0 // the page handler runs
		}
		return resp.Code
	}
	pages := []string{"GET /-/snippets", "GET /-/snippets/new", "GET /-/snippets/" + s.Slug, "POST /-/snippets/" + s.Slug + "/fork"}
	for _, req := range pages {
		assert.Zero(t, page(req), req)
	}
	require.NoError(t, ssoenforce_model.InsertEnforcement(t.Context(), 0, 1))
	ssoenforce_model.ResetCache()
	defer ssoenforce_model.ResetCache()
	for _, req := range pages {
		assert.Equal(t, http.StatusForbidden, page(req), req)
	}
	routes, err := os.ReadFile("../web.go")
	require.NoError(t, err)
	assert.Contains(t, string(routes), "}, reqSignIn, slithub_web.SnippetSSO)", "the check guards the page group")
}

func TestSnippetGitTokenPolicy(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer registry.Replace(nil)
	registry.Replace(nil)
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	s := newSnippet(t, doer)
	const plain, elsewhere, selected, whole = int64(9001), int64(9002), int64(9003), int64(9004)
	require.NoError(t, tokenscope.SaveRestriction(t.Context(), &tokenscope.Restriction{TokenID: whole, OwnerID: doer.ID}))
	require.NoError(t, tokenscope.SaveRestriction(t.Context(), &tokenscope.Restriction{TokenID: elsewhere, OwnerID: 3}))
	require.NoError(t, tokenscope.SaveRestriction(t.Context(), &tokenscope.Restriction{TokenID: selected, OwnerID: doer.ID, RepoIDs: []int64{1}}))

	refs := func(tokenID int64, service string, scope auth_model.AccessTokenScope) *httptest.ResponseRecorder {
		return snippetGit(t, SnippetGitInfoRefs, "GET /-/snippets/x/info/refs?service=git-"+service, s.Slug, tokenID, scope)
	}
	upload := func(tokenID int64, scope auth_model.AccessTokenScope) *httptest.ResponseRecorder {
		return snippetGit(t, SnippetGitUploadPack, "POST /-/snippets/x/git-upload-pack", s.Slug, tokenID, scope)
	}
	receive := func(tokenID int64, scope auth_model.AccessTokenScope) *httptest.ResponseRecorder {
		return snippetGit(t, SnippetGitReceivePack, "POST /-/snippets/x/git-receive-pack", s.Slug, tokenID, scope)
	}
	const read, write = auth_model.AccessTokenScope("read:repository"), auth_model.AccessTokenScope("write:repository")

	assert.Equal(t, http.StatusOK, refs(plain, "upload-pack", read).Code)
	assert.Equal(t, http.StatusOK, refs(whole, "upload-pack", read).Code, "restricted to the owner, no selected repositories")
	for _, resp := range []*httptest.ResponseRecorder{refs(selected, "upload-pack", read), refs(selected, "receive-pack", write), upload(selected, read), receive(selected, write)} {
		assert.Equal(t, http.StatusNotFound, resp.Code)
		assert.Equal(t, "Snippet not found", strings.TrimSpace(resp.Body.String()))
	}
	resp := refs(elsewhere, "upload-pack", read)
	assert.Equal(t, http.StatusNotFound, resp.Code)
	assert.Contains(t, resp.Body.String(), "Repository not found")
	assert.Equal(t, http.StatusForbidden, upload(plain, "public-only,read:repository").Code)
	assert.Equal(t, http.StatusForbidden, upload(plain, "read:user").Code)
	assert.Equal(t, http.StatusForbidden, receive(plain, read).Code)
	assert.Equal(t, http.StatusOK, upload(plain, read).Code)
	assert.Equal(t, http.StatusOK, receive(plain, write).Code)
	assert.Equal(t, http.StatusOK, receive(whole, write).Code, "push with a token restricted to the owner (RS-27)")

	t.Run("lookup error", func(t *testing.T) {
		defer test.MockVariableValue(&getRestriction, func(context.Context, int64) (*tokenscope.Restriction, error) {
			return nil, errors.New("db down")
		})()
		for _, resp := range []*httptest.ResponseRecorder{refs(plain, "upload-pack", read), upload(plain, read), receive(plain, write)} {
			assert.Equal(t, http.StatusInternalServerError, resp.Code)
			assert.Equal(t, "Internal Server Error", strings.TrimSpace(resp.Body.String()), "no Git process wrote")
		}
	})

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: "token_policy." + tokenscope.TypePersonal, Value: registry.TokenPolicyBlocked}})
	resp = refs(plain, "upload-pack", read)
	assert.Equal(t, http.StatusUnauthorized, resp.Code)
	assert.Contains(t, resp.Body.String(), "token: rule token_policy")
}

// pushSnippet posts a receive-pack request of the owner that adds one commit on main, and returns that commit.
func pushSnippet(t *testing.T, s *snippet_model.Snippet) (*httptest.ResponseRecorder, string) {
	repo := snippet_model.StorageRepo(s.ID)
	run := func(stdin string, cmd *gitcmd.Command) string {
		env := append(os.Environ(), "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com")
		out, _, err := cmd.WithRepo(repo).WithEnv(env).WithStdinBytes([]byte(stdin)).RunStdString(t.Context())
		require.NoError(t, err)
		return out
	}
	old := strings.TrimSpace(run("", gitcmd.NewCommand("rev-parse", "refs/heads/main")))
	tree := strings.TrimSpace(run("", gitcmd.NewCommand("rev-parse", "refs/heads/main^{tree}")))
	next := strings.TrimSpace(run("", gitcmd.NewCommand("commit-tree", "-m", "push", "-p").AddDynamicArguments(old, tree)))
	return postPush(t, s, old, next, run("", gitcmd.NewCommand("pack-objects", "--stdout"))), next // the objects are there already
}

// postPush posts a receive-pack request of the owner that moves main from old to next with pack.
func postPush(t *testing.T, s *snippet_model.Snippet, old, next, pack string) *httptest.ResponseRecorder {
	line := old + " " + next + " refs/heads/main\x00report-status\n"
	body := fmt.Sprintf("%04x%s0000", len(line)+4, line) + pack

	ctx, resp := contexttest.MockContext(t, "POST /-/snippets/x/git-receive-pack")
	contexttest.LoadUser(t, ctx, s.OwnerID)
	ctx.IsSigned = true
	ctx.SetPathParam("slug", s.Slug)
	ctx.Req.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	ctx.Req.Body = io.NopCloser(strings.NewReader(body))
	SnippetGitReceivePack(ctx)
	return resp
}

func mainOf(t *testing.T, s *snippet_model.Snippet) string {
	out, _, err := gitcmd.NewCommand("rev-parse", "refs/heads/main").WithRepo(snippet_model.StorageRepo(s.ID)).RunStdString(t.Context())
	require.NoError(t, err)
	return strings.TrimSpace(out)
}

func TestSnippetReceivePackTipsFailure(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	s := newSnippet(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}))
	old := mainOf(t, s)
	reset := test.MockVariableValue(&snippetRefTips, func(context.Context, *snippet_model.Snippet) ([]string, error) {
		return nil, errors.New("git failed")
	})
	resp, _ := pushSnippet(t, s)
	reset()
	assert.Equal(t, http.StatusInternalServerError, resp.Code)
	assert.Equal(t, "Snippet scan unavailable", strings.TrimSpace(resp.Body.String()))
	assert.Equal(t, old, mainOf(t, s), "no Git process ran")

	resp, next := pushSnippet(t, s)
	assert.Equal(t, http.StatusOK, resp.Code)
	assert.Equal(t, next, mainOf(t, s))
}

// goneRequest is a request context that reports its client as gone.
type goneRequest struct{ reqctx.RequestContext }

func (goneRequest) Err() error { return context.Canceled }

func TestSnippetReceivePackScanFailure(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	s := newSnippet(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}))
	scanned := false
	var web *web_context.Context
	defer test.MockVariableValue(&snippetRefTips, func(ctx context.Context, s *snippet_model.Snippet) ([]string, error) {
		web = ctx.(*web_context.Context)
		return slithub_snippet.RefTips(ctx, s)
	})()
	defer test.MockVariableValue(&snippetScanNew, func(ctx context.Context, _ *user_model.User, _ *snippet_model.Snippet, _ []string) error {
		web.RequestContext = goneRequest{web.RequestContext} // the client disconnected
		assert.NoError(t, ctx.Err(), "the scan outlives the request")
		scanned = true
		return errors.New("git failed")
	})()
	resp, next := pushSnippet(t, s)
	assert.True(t, scanned)
	assert.Equal(t, http.StatusOK, resp.Code)
	assert.Equal(t, next, mainOf(t, s))
	unittest.AssertNotExistsBean(t, &snippet_model.Finding{Pattern: "github_token"})
}

func TestSnippetViewFindingsLimit(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	s := newSnippet(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}))
	for i := range 101 {
		require.NoError(t, snippet_model.InsertFinding(t.Context(), &snippet_model.Finding{SnippetID: s.ID, CommitSHA: strings.Repeat("a", 40), Path: fmt.Sprintf("f%03d", i), Pattern: "github_token"}))
	}
	ctx, resp := contexttest.MockContext(t, "GET /-/snippets/x", contexttest.MockContextOption{Render: templates.PageRenderer(), SessionStore: session.NewMockMemStore("findings")})
	contexttest.LoadUser(t, ctx, 2)
	ctx.SetPathParam("slug", s.Slug)
	translation.InitLocales(t.Context())
	ctx.TemplateContext["Locale"] = translation.NewLocale("en-US")
	SnippetView(ctx)
	require.Equal(t, http.StatusOK, resp.Code)
	page := resp.Body.String()
	assert.Equal(t, 100, strings.Count(page, `class="slithub-snippet-finding`))
	assert.Contains(t, page, `data-path="f100"`)
	assert.NotContains(t, page, `data-path="f000"`)
	assert.Contains(t, page, "1 more findings are not shown.")
}

// packEntry is one object of a pack built by the test: a whole blob, or a delta against the blob base.
type packEntry struct {
	base []byte // nil: data is a whole blob
	data []byte // the blob, or the line the delta appends to base
}

func blobID(b []byte) []byte {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	return h.Sum(nil)
}

// pushPack builds a pack outside the snippet folder (one new commit on the tree of main, then the entries), pushes
// it and returns the commit.
func pushPack(t *testing.T, s *snippet_model.Snippet, entries ...packEntry) (*httptest.ResponseRecorder, string) {
	old := mainOf(t, s)
	tree, _, err := gitcmd.NewCommand("rev-parse", "refs/heads/main^{tree}").WithRepo(snippet_model.StorageRepo(s.ID)).RunStdString(t.Context())
	require.NoError(t, err)
	commit := fmt.Appendf(nil, "tree %s\nparent %s\nauthor a <a@example.com> 1700000000 +0000\ncommitter a <a@example.com> 1700000000 +0000\n\npush\n", strings.TrimSpace(tree), old)
	sum := sha1.New()
	fmt.Fprintf(sum, "commit %d\x00", len(commit))
	sum.Write(commit)
	next := hex.EncodeToString(sum.Sum(nil))

	var pack bytes.Buffer
	pack.WriteString("PACK")
	require.NoError(t, binary.Write(&pack, binary.BigEndian, []uint32{2, uint32(len(entries) + 1)}))
	object := func(kind byte, base, data []byte) {
		size := len(data)
		c := kind<<4 | byte(size&0x0f)
		for size >>= 4; size > 0; size >>= 7 {
			pack.WriteByte(c | 0x80)
			c = byte(size & 0x7f)
		}
		pack.WriteByte(c)
		pack.Write(base)
		z := zlib.NewWriter(&pack)
		_, err := z.Write(data)
		require.NoError(t, err)
		require.NoError(t, z.Close())
	}
	object(1, nil, commit)
	for _, e := range entries {
		if e.base == nil {
			object(3, nil, e.data)
			continue
		}
		// a delta: both sizes, one copy of the whole base (offset 0, three size bytes), one insert
		delta := binary.AppendUvarint(binary.AppendUvarint(nil, uint64(len(e.base))), uint64(len(e.base)+len(e.data)))
		n := len(e.base)
		delta = append(delta, 0xf0, byte(n), byte(n>>8), byte(n>>16), byte(len(e.data)))
		object(7, blobID(e.base), append(delta, e.data...))
	}
	trailer := sha1.Sum(pack.Bytes())
	pack.Write(trailer[:])
	return postPush(t, s, old, next, pack.String()), next
}

func TestSnippetReceivePackMaxSize(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer registry.Replace(nil)
	limit := func(mib int64) {
		registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySnippetsMaxSizeMB, Value: mib}})
	}
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	size := func(s *snippet_model.Snippet) int64 {
		n, err := git.CalcRepositorySize(snippet_model.StorageRepo(s.ID))
		require.NoError(t, err)
		return n
	}
	random := func(n int) []byte {
		b := make([]byte, n)
		_, err := rand.Read(b)
		require.NoError(t, err)
		return b
	}

	s := newSnippet(t, doer)
	big := packEntry{data: random(2 << 20)}
	old := mainOf(t, s)
	limit(1)
	t.Run("the scan answers before the rest of a refused push is read", func(t *testing.T) { // arm 1
		var web *web_context.Context
		defer test.MockVariableValue(&snippetRefTips, func(ctx context.Context, s *snippet_model.Snippet) ([]string, error) {
			web = ctx.(*web_context.Context)
			return slithub_snippet.RefTips(ctx, s)
		})()
		unread := func() int { n, _ := web.Req.Body.Read(make([]byte, 1)); return n }
		atScan := 0
		defer test.MockVariableValue(&snippetScanNew, func(context.Context, *user_model.User, *snippet_model.Snippet, []string) error {
			atScan = unread()
			return nil
		})()
		pushPack(t, s, big)
		assert.Equal(t, 1, atScan, "the scan does not wait for the body")
		assert.Zero(t, unread(), "the body is read to its end")
	})
	assert.Equal(t, old, mainOf(t, s), "a pack over the limit moves nothing")
	assert.Less(t, size(s), int64(1<<20), "and leaves nothing")
	limit(0)
	_, next := pushPack(t, s, big) // arm 2
	assert.Equal(t, next, mainOf(t, s), "without a limit the same pack is taken")

	limit(0)
	full := random(900 << 10)
	content := string(full)
	level := snippet_model.Private
	s, err := slithub_snippet.Create(t.Context(), doer, slithub_snippet.CreateOptions{Title: "t", Content: content, Visibility: &level})
	require.NoError(t, err)
	limit(1)
	var versions [][]byte
	var deltas []packEntry
	for i := range 5 {
		line := fmt.Appendf(nil, "line %d\n", i)
		deltas = append(deltas, packEntry{base: full, data: line})
		versions = append(versions, append(bytes.Clone(full), line...))
	}
	_, next = pushPack(t, s, deltas...) // arm 3
	assert.Equal(t, next, mainOf(t, s), "a thin pack within the limit is taken")
	assert.Less(t, size(s), int64(2<<20), "the pack is kept as it came")

	limit(3) // arm 4: each delta against another stored version, so Git appends five whole bases
	before := size(s)
	deltas = nil
	for _, v := range versions {
		deltas = append(deltas, packEntry{base: v, data: []byte("more\n")})
	}
	_, next = pushPack(t, s, deltas...)
	assert.Equal(t, next, mainOf(t, s))
	grown := size(s) - before
	t.Logf("five deltas against five bases grew the folder by %d bytes", grown)
	assert.LessOrEqual(t, grown, int64(5*(900<<10)+100<<10))
	room, err := slithub_snippet.PushLimit(s)
	require.NoError(t, err)
	assert.Equal(t, "1", room, "a full snippet")
	resp, _ := pushPack(t, s)
	assert.Equal(t, next, mainOf(t, s), "takes no push")
	assert.Contains(t, resp.Body.String(), "unpacker error") // the reason goes to the side band, which this client does not ask for
}
