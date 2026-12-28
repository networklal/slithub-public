// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-COLLAB-03-005

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"testing"
	"time"

	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	wiki_service "gitea.dev/services/wiki"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func wikiTestCtx(t *testing.T, page string, user int64, form url.Values) (*context.Context, *httptest.ResponseRecorder) {
	ctx, resp := contexttest.MockContext(t, "user2/repo1/wiki/")
	ctx.SetPathParamRaw("*", page) // as chi gives it: not escaped again
	contexttest.LoadUser(t, ctx, user)
	contexttest.LoadRepo(t, ctx, 1)
	if form != nil {
		contexttest.MockRequestPostForm(ctx.Req, form)
	}
	return ctx, resp
}

func wikiForm(title, format string) url.Values {
	return url.Values{"title": {title}, "content": {testWikiContent}, "message": {testWikiMessage}, "format": {format}}
}

func TestWikiPostFormat(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx, _ := wikiTestCtx(t, "", 2, wikiForm("Fmt", "asciidoc"))
	NewWikiPost(ctx)
	require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())
	assert.Equal(t, testWikiContent, wikiFileByPath(t, ctx.Repo.Repository, "Fmt.adoc"))

	ctx, resp := wikiTestCtx(t, "", 2, wikiForm("Bad", "html"))
	NewWikiPost(ctx)
	assert.Equal(t, http.StatusBadRequest, ctx.Resp.WrittenStatus())
	assert.Equal(t, "slithub.wiki.format_rule", test.ParseJSONError(resp.Body.Bytes()).ErrorMessage)
}

func TestWikiAttachmentsDisabled(t *testing.T) {
	unittest.PrepareTestEnv(t)
	post := func(title string) (int, string) {
		var body bytes.Buffer
		w := multipart.NewWriter(&body)
		for k, v := range wikiForm(title, "markdown") {
			require.NoError(t, w.WriteField(k, v[0]))
		}
		part, err := w.CreateFormFile("attachments", "a.txt")
		require.NoError(t, err)
		_, _ = part.Write([]byte("a"))
		require.NoError(t, w.Close())
		ctx, resp := wikiTestCtx(t, "", 2, nil)
		ctx.Req.Method = http.MethodPost
		ctx.Req.Header.Set("Content-Type", w.FormDataContentType())
		ctx.Req.Body = io.NopCloser(&body)
		ctx.Req.Form, ctx.Req.PostForm = nil, nil
		NewWikiPost(ctx)
		return ctx.Resp.WrittenStatus(), resp.Body.String()
	}
	reset := test.MockVariableValue(&setting.Attachment.Enabled, false)
	for _, show := range []func(*context.Context){NewWiki, EditWiki} {
		ctx, _ := wikiTestCtx(t, "Home", 2, nil)
		show(ctx)
		assert.Equal(t, false, ctx.Data["SlithubWikiAttachmentsEnabled"])
	}
	status, body := post("Off")
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Contains(t, body, "slithub.wiki.attachment_enabled")
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	assert.Empty(t, wikiFileByPath(t, repo, "Off.md"))
	reset()

	ctx, _ := wikiTestCtx(t, "Home", 2, nil)
	NewWiki(ctx)
	assert.Equal(t, true, ctx.Data["SlithubWikiAttachmentsEnabled"])
	status, _ = post("On")
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "a", wikiFileByPath(t, repo, "uploads/On/a.txt"))
}

func TestWikiNestedLastCommit(t *testing.T) {
	unittest.PrepareTestEnv(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	first := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	second := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	require.NoError(t, wiki_service.AddWikiPage(t.Context(), first, repo, "guides/setup", "nested", "m"))
	require.NoError(t, wiki_service.AddWikiPage(t.Context(), second, repo, "setup", "root", "m"))
	for page, author := range map[string]*user_model.User{"guides/setup": first, "setup": second} {
		ctx, _ := wikiTestCtx(t, page, 2, nil)
		Wiki(ctx)
		require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus(), page)
		assert.Equal(t, author.NewGitSig().Email, ctx.Data["Committer"].(*git.Signature).Email, page)
		assert.Equal(t, page, ctx.Data["Title"])
	}
	ctx, _ := wikiTestCtx(t, "guides/setup", 2, nil)
	WikiRevision(ctx)
	assert.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())
}

func TestWikiEditUnchangedTitle(t *testing.T) {
	unittest.PrepareTestEnv(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	// names the web form refuses or would write differently today
	require.NoError(t, wiki_service.AddWikiPage(t.Context(), doer, repo, ".notes.md", "old", "m"))
	require.NoError(t, wiki_service.AddWikiPage(t.Context(), doer, repo, "a%2Fb", "old", "m"))
	for web, c := range map[string]struct{ title, file string }{".notes": {".notes", ".notes.md"}, "a%2Fb": {"a/b", "a%2Fb.md"}} {
		ctx, _ := wikiTestCtx(t, web, 2, wikiForm(c.title, "markdown"))
		EditWikiPost(ctx)
		require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus(), web)
		assert.Equal(t, testWikiContent, wikiFileByPath(t, repo, c.file))
	}
	assert.Empty(t, wikiFileByPath(t, repo, "a/b.md"))
}

func TestWikiEditEmptyPath(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx, _ := wikiTestCtx(t, "", 2, wikiForm("Home", "markdown"))
	EditWikiPost(ctx)
	require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())
	assert.Equal(t, testWikiContent, wikiFileByPath(t, ctx.Repo.Repository, "Home.md"))
}

func TestWikiPageListBudget(t *testing.T) {
	unittest.PrepareTestEnv(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	require.NoError(t, wiki_service.AddWikiPage(t.Context(), doer, repo, "guides/setup", "nested", "m"))
	list := func() []PageMeta {
		ctx, _ := wikiTestCtx(t, "?action=_pages", 2, nil)
		WikiPages(ctx)
		require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())
		return ctx.Data["Pages"].([]PageMeta)
	}
	restore := test.MockVariableValue(&wikiListTimeBudget, time.Minute) // a loaded host must not fail this half
	timed := list()
	restore()
	for _, page := range timed {
		assert.NotZero(t, page.UpdatedUnix, page.Name)
	}
	defer test.MockVariableValue(&wikiListTimeBudget, 0)()
	untimed := list()
	assert.Len(t, untimed, len(timed))
	for _, page := range untimed {
		assert.Zero(t, page.UpdatedUnix, page.Name)
	}
}

func TestWikiRevisionPaging(t *testing.T) {
	unittest.PrepareTestEnv(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	require.NoError(t, wiki_service.AddWikiPage(t.Context(), doer, repo, "Paged", "v0", "m0"))
	for _, content := range []string{"v1", "v2"} {
		require.NoError(t, wiki_service.EditWikiPage(t.Context(), doer, repo, "Paged", "Paged", content, content))
	}
	defer test.MockVariableValue(&setting.Git.CommitsRangeSize, 2)()
	var ids []string
	for page, want := range []int{2, 1} {
		ctx, _ := wikiTestCtx(t, "Paged", 2, nil)
		ctx.Req.Form = url.Values{"action": {"_revision"}, "page": {strconv.Itoa(page + 1)}}
		WikiRevision(ctx)
		require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())
		commits := ctx.Data["Commits"].([]*git_model.SignCommitWithStatuses)
		require.Len(t, commits, want)
		for _, c := range commits {
			ids = append(ids, c.GitCommit.ID.String())
		}
		assert.EqualValues(t, 3, ctx.Data["CommitCount"])
	}
	slices.Sort(ids)
	assert.Len(t, slices.Compact(ids), 3, "none twice and none missing")
}

func TestWikiEditMissingReservedPage(t *testing.T) {
	unittest.PrepareTestEnv(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	// a pushed page with a reserved name stays editable
	require.NoError(t, wiki_service.AddWikiPage(t.Context(), doer, repo, "docs/raw.md", "old", "m"))
	ctx, _ := wikiTestCtx(t, "docs/raw", 2, wikiForm("docs/raw", "markdown"))
	EditWikiPost(ctx)
	require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())
	assert.Equal(t, testWikiContent, wikiFileByPath(t, repo, "docs/raw.md"))

	// an edit of a missing page creates it, so the reserved names hold
	for _, name := range []string{"uploads/Home/x", "commit/x", "other/raw"} {
		ctx, _ := wikiTestCtx(t, name, 2, wikiForm(name, "markdown"))
		EditWikiPost(ctx)
		assert.Equal(t, http.StatusBadRequest, ctx.Resp.WrittenStatus(), name)
		assert.Empty(t, wikiFileByPath(t, repo, name+".md"), name)
	}
	assert.Error(t, wiki_service.EditWikiPage(t.Context(), doer, repo, "raw", "raw", "x", "m"))
	assert.Empty(t, wikiFileByPath(t, repo, "raw.md"))
}
