// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package isolation

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/contenthost"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const contentHost = "content.example.test"

func configure(t *testing.T) {
	cfg, err := setting.NewConfigProviderFromData("[server]\nSLITHUB_CONTENT_HOST = " + contentHost + "\n")
	require.NoError(t, err)
	t.Cleanup(test.MockVariableValue(&setting.CfgProvider, cfg))
	t.Cleanup(test.MockVariableValue(&setting.AppDomain, "example.test"))
	t.Cleanup(test.MockVariableValue(&setting.AppURL, "https://example.test/"))
	t.Cleanup(test.MockVariableValue(&setting.AppSubURL, ""))
	t.Cleanup(test.MockVariableValue(&setting.SecretKey, "unit test key, not a secret"))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySecuritySubdomainIsolation, Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })
}

// call sends one request through the host rule; next is nil when the rule must not reach the application.
func call(method, target string, header http.Header, next http.HandlerFunc) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://"+contentHost+target, nil)
	for k, v := range header {
		req.Header[k] = v
	}
	if next == nil {
		next = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }
	}
	resp := httptest.NewRecorder()
	TakeSignature(HostRule(next)).ServeHTTP(resp, req)
	return resp
}

// served is the answer of an attachment that the application serves.
func served(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Disposition", "inline; filename=a")
	w.WriteHeader(http.StatusOK)
}

func TestHostRuleContentPathsOnly(t *testing.T) {
	configure(t)
	for _, p := range []string{
		"/o/r/raw/branch/main/a", "/o/r/media/blob/abc", "/o/r/render/tag/v1/a", "/o/r/wiki/raw/a.png",
	} {
		assert.Equal(t, http.StatusTeapot, call(http.MethodGet, p, nil, nil).Code, p)
	}
	for _, p := range []string{ // attachment paths pass a served attachment only (D20)
		"/attachments/u", "/o/r/attachments/u", "/o/r/issues/1/attachments/u", "/o/r/pulls/1/attachments/u",
		"/o/r/releases/attachments/u", "/o/r/releases/download/v1/a",
	} {
		assert.Equal(t, http.StatusOK, call(http.MethodGet, p, nil, served).Code, p)
	}
	for _, p := range []string{"/", "/user/login", "/api/v1/version", "/api/packages/raw/x", "/o/r/src/branch/raw/x"} {
		assert.Equal(t, http.StatusNotFound, call(http.MethodGet, p, nil, nil).Code, p)
	}
	assert.Equal(t, http.StatusMethodNotAllowed, call(http.MethodPost, "/o/r/raw/branch/main/a", nil, nil).Code)

	main := httptest.NewRecorder()
	TakeSignature(HostRule(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))).
		ServeHTTP(main, httptest.NewRequest(http.MethodPost, "http://example.test/user/login", nil))
	assert.Equal(t, http.StatusTeapot, main.Code, "the main host is not limited")
}

func TestContentHostStripsCookiesAndAuthorizationBothWays(t *testing.T) {
	configure(t)
	header := http.Header{"Cookie": {"a=b"}, "Authorization": {"token x"}}
	header.Set(setting.ReverseProxyAuthUser, "someone")
	header.Set("PRIVATE-TOKEN", "x")
	header.Set("X-Gitea-Fetch-Action", "1")
	resp := call(http.MethodGet, "/o/r/raw/branch/main/a?token=x&access_token=y&go%2Dget=1&keep=1", header, func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.Header.Get("Cookie"))
		assert.Empty(t, r.Header.Get("Authorization"))
		assert.Empty(t, r.Header.Get(setting.ReverseProxyAuthUser))
		assert.Empty(t, r.Header.Get("PRIVATE-TOKEN"))
		assert.Empty(t, r.Header.Get("X-Gitea-Fetch-Action"))
		assert.NotContains(t, r.RequestURI, "token")
		assert.Equal(t, "keep=1", r.URL.RawQuery)
		w.Header().Add("Set-Cookie", "s=1; Domain=example.test")
		_, _ = w.Write([]byte("x"))
	})
	assert.Equal(t, http.StatusOK, resp.Code)
	assert.Empty(t, resp.Header().Values("Set-Cookie"))
	assert.Equal(t, "no-referrer", resp.Header().Get("Referrer-Policy"))
}

func TestContentHostAnswersCarrySandbox(t *testing.T) {
	configure(t)
	answer := func(contentType, policy string) string {
		return call(http.MethodGet, "/o/r/raw/branch/main/a", nil, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", contentType)
			if policy != "" {
				w.Header().Set("Content-Security-Policy", policy)
			}
			w.WriteHeader(http.StatusOK)
		}).Header().Get("Content-Security-Policy")
	}
	for _, contentType := range []string{"text/html", "image/svg+xml"} {
		assert.Equal(t, contenthost.SandboxPolicy, answer(contentType, ""), contentType)
		assert.Equal(t, contenthost.SandboxPolicy, answer(contentType, "sandbox allow-same-origin"), contentType)
		assert.Equal(t, contenthost.SandboxPolicy, answer(contentType, "default-src 'self'"), contentType)
	}
	assert.Equal(t, "default-src 'none'; style-src 'unsafe-inline'", answer("application/pdf", "default-src 'none'; style-src 'unsafe-inline'"))
}

func TestSignedURLParametersNotLogged(t *testing.T) {
	configure(t)
	q := contenthost.Sign("/o/r/raw/branch/main/a", 2, time.Now())
	called := false
	resp := call(http.MethodGet, "/o/r/raw/branch/main/a?"+q.Encode()+"&sl%5Fs=again", nil, func(w http.ResponseWriter, r *http.Request) {
		called = true
		assert.NotContains(t, r.RequestURI, "sl_")
		assert.NotContains(t, r.URL.RawQuery, "sl")
		assert.Equal(t, int64(2), contenthost.SignedUser(r.Context()))
		w.WriteHeader(http.StatusOK)
	})
	assert.True(t, called, "the loggers run behind the host rule")
	assert.Equal(t, http.StatusOK, resp.Code)
}

func signedCall(t *testing.T, uid int64, store reqctx.RequestContext) (*user_model.User, error) {
	req := httptest.NewRequest(http.MethodGet, "/o/r/raw/branch/main/a", nil)
	req = req.WithContext(contenthost.WithSigned(req.Context(), uid))
	return (&SignedContentURL{}).Verify(req, nil, store, nil)
}

func TestSignedURLRefusesInactiveOrProhibitedUser(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	store := reqctx.NewRequestContextForTest(t)
	for _, uid := range []int64{0, 9, 999999, 3} { // none, inactive, missing, an organisation
		u, err := signedCall(t, uid, store)
		require.NoError(t, err)
		assert.Nil(t, u, uid)
	}
	u, err := signedCall(t, 2, store)
	require.NoError(t, err)
	require.NotNil(t, u)
	assert.Equal(t, true, store.GetData()[SignedContentKey])

	_, err = db.GetEngine(t.Context()).ID(2).Cols("prohibit_login").Update(&user_model.User{ProhibitLogin: true})
	require.NoError(t, err)
	u, err = signedCall(t, 2, store)
	require.NoError(t, err)
	assert.Nil(t, u)
}

func TestExpiredLinkGoesToSourcePage(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	configure(t)
	expired := func(path string) *httptest.ResponseRecorder {
		q := contenthost.Sign(path, 2, time.Now().Add(-time.Hour))
		return call(http.MethodGet, path+"?"+q.Encode(), nil, nil)
	}
	source := func(path, want string) {
		resp := expired(path)
		assert.Equal(t, http.StatusFound, resp.Code, path)
		assert.Equal(t, "https://example.test"+want, resp.Header().Get("Location"), path)
		assert.Empty(t, resp.Body.String(), path)
	}
	source("/user2/repo1/raw/branch/master/README.md", "/user2/repo1/src/branch/master/README.md")
	source("/user2/repo1/media/commit/abc/a.png", "/user2/repo1/src/commit/abc/a.png")
	source("/user2/repo1/raw/blob/abc", "/user2/repo1")
	source("/user2/repo1/wiki/raw/a.png", "/user2/repo1/wiki")
	for _, path := range []string{
		"/attachments/a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11", // an issue attachment
		"/attachments/a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a19", // a release attachment
		"/attachments/no-such-attachment",
	} {
		concealed(t, expired(path), path)
	}
}

// concealed asserts the one answer of a refused attachment (D19).
func concealed(t *testing.T, resp *httptest.ResponseRecorder, msg string) {
	t.Helper()
	assert.Equal(t, http.StatusNotFound, resp.Code, msg)
	assert.Equal(t, "Not Found\n", resp.Body.String(), msg)
	assert.Equal(t, http.Header{
		"Content-Type":            {"text/plain; charset=utf-8"},
		"X-Content-Type-Options":  {"nosniff"},
		"Content-Security-Policy": {contenthost.SandboxPolicy},
		"Referrer-Policy":         {"no-referrer"},
		"Cache-Control":           {"private, no-store"},
		"Content-Length":          {"10"},
	}, resp.Header(), msg)
}

func serveDirect(t *testing.T, on bool) {
	t.Cleanup(test.MockVariableValue(&setting.Attachment.Storage, &setting.Storage{
		Type: setting.MinioStorageType, MinioConfig: setting.MinioStorageConfig{ServeDirect: on},
	}))
}

func TestRefusedAttachmentConcealed(t *testing.T) {
	configure(t)
	const path = "/o/r/releases/download/v1/a"
	answer := func(method string, code int, disposition bool, location string) *httptest.ResponseRecorder {
		return call(method, path, nil, func(w http.ResponseWriter, _ *http.Request) {
			h := w.Header()
			h.Set("Set-Cookie", "s=1")
			h.Set("ETag", `"named"`)
			h.Set("Last-Modified", "Mon, 02 Jan 2006 15:04:05 GMT")
			h.Set("WWW-Authenticate", "Basic")
			h.Set("Content-Type", "text/html")
			h.Set("X-Named", "owner/repo")
			if disposition {
				h.Set("Content-Disposition", "inline; filename=named")
			}
			if location != "" {
				h.Set("Location", location)
			}
			w.WriteHeader(code)
			_, _ = w.Write([]byte("named"))
		})
	}
	serveDirect(t, false)
	for _, code := range []int{401, 403, 404, 500} {
		concealed(t, answer(http.MethodGet, code, true, ""), http.StatusText(code))
	}
	// the header that turns a redirect or an error into a 200 answer never reaches the application (D23)
	concealed(t, call(http.MethodGet, path, http.Header{"X-Gitea-Fetch-Action": {"1"}}, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Gitea-Fetch-Action") != "" {
			served(w, r)
			return
		}
		http.Redirect(w, r, "/user/login", http.StatusSeeOther)
	}), "a fetch-action request")
	concealed(t, answer(http.MethodGet, http.StatusOK, false, ""), "a page of the platform")
	concealed(t, answer(http.MethodGet, http.StatusPartialContent, false, ""), "a page, partial")
	concealed(t, answer(http.MethodGet, http.StatusMovedPermanently, true, "/o/r2"), "a relative redirect")
	concealed(t, answer(http.MethodGet, http.StatusSeeOther, true, "/user/login"), "a sign-in redirect")
	concealed(t, answer(http.MethodGet, http.StatusSeeOther, true, "https://storage.test/o"), "storage without SERVE_DIRECT")
	concealed(t, answer(http.MethodGet, http.StatusFound, true, "https://EXAMPLE.TEST:443/o/r"), "the main host")
	head := answer(http.MethodHead, http.StatusNotFound, true, "")
	assert.Equal(t, http.StatusNotFound, head.Code)
	assert.Empty(t, head.Body.String())

	for _, code := range []int{200, 206} {
		resp := answer(http.MethodGet, code, true, "")
		assert.Equal(t, code, resp.Code)
		assert.Equal(t, "named", resp.Body.String())
	}
	for _, code := range []int{304, 416, 429, 503} {
		assert.Equal(t, code, answer(http.MethodGet, code, false, "").Code)
	}
	assert.Equal(t, http.StatusPermanentRedirect, answer(http.MethodGet, http.StatusPermanentRedirect, false, "https://"+contentHost+path).Code, "D21")
	concealed(t, answer(http.MethodGet, http.StatusPermanentRedirect, false, "http://"+contentHost+path), "the content host over plain HTTP")

	serveDirect(t, true)
	assert.Equal(t, http.StatusSeeOther, answer(http.MethodGet, http.StatusSeeOther, false, "https://storage.test/o").Code)
	concealed(t, answer(http.MethodGet, http.StatusFound, true, "https://EXAMPLE.TEST:443/o/r"), "the main host with SERVE_DIRECT")
	concealed(t, answer(http.MethodGet, http.StatusFound, true, "//storage.test/o"), "not an absolute address")

	refusedSignature := func(uuid string) *httptest.ResponseRecorder {
		q := contenthost.Sign("/attachments/other", 2, time.Now())
		return call(http.MethodGet, "/attachments/"+uuid+"?"+q.Encode(), nil, nil)
	}
	existing, unknown := refusedSignature("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"), refusedSignature("no-such-attachment")
	concealed(t, existing, "an existing UUID")
	concealed(t, unknown, "an unknown UUID")
}

func TestSignatureRemovedOnEveryHost(t *testing.T) {
	configure(t)
	// the group "old/sub" was moved and is now the top-level organisation org3
	grouptree.Replace(nil, map[int64]string{3: "org3"}, []grouptree.Redirect{{LowerOldPath: "old/sub", OrgID: 3}})
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	for _, host := range []string{"example.test", contentHost} {
		const path = "/old/sub/repo/raw/branch/main/a"
		req := httptest.NewRequest(http.MethodGet, "http://"+host+path+"?keep=1&sl_u=2&sl%5Fe=3&sl_s=x", nil)
		req.Header.Set("Referer", "https://"+host+"/p?sl%5Fs=x&other=1")
		chiCtx := chi.NewRouteContext()
		chiCtx.RoutePath = path
		req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, chiCtx))
		reached := false
		TakeSignature(grouptree.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			reached = true
			assert.Equal(t, "keep=1", r.URL.RawQuery, host)
			assert.Equal(t, path+"?keep=1", strings.TrimPrefix(r.RequestURI, "http://"+host), host)
			assert.Equal(t, "https://"+host+"/p", r.Referer(), host)
			moved := grouptree.MovedFrom(r.Context())
			require.NotNil(t, moved, host)
			assert.Contains(t, moved.Location, "keep=1", host)
			assert.NotContains(t, moved.Location, "sl_", host)
		}))).ServeHTTP(httptest.NewRecorder(), req)
		assert.True(t, reached, host)
	}

	// without one of the three names nothing changes, also while the switch is off
	registry.Replace(nil)
	req := httptest.NewRequest(http.MethodGet, "http://example.test/a?x=%2f&&sl=1", nil)
	req.Header.Set("Referer", "https://example.test/p?q=sl_s")
	uri := req.RequestURI
	TakeSignature(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		assert.Same(t, req, r)
		assert.Equal(t, uri, r.RequestURI)
		assert.Equal(t, "x=%2f&&sl=1", r.URL.RawQuery)
		assert.Equal(t, "https://example.test/p?q=sl_s", r.Referer())
	})).ServeHTTP(httptest.NewRecorder(), req)
}

func TestReleaseDownloadLinkSigned(t *testing.T) {
	configure(t)
	ctx, done := reqctx.NewRequestContext(t.Context(), "test")
	defer done()
	reqctx.GetRequestDataStore(ctx).GetData()["SignedUserID"] = int64(7)
	signed := func(link string) *url.URL {
		u, err := url.Parse(contenthost.URL(ctx, link))
		require.NoError(t, err)
		require.Equal(t, contentHost, u.Host, link)
		return u
	}
	u := signed("/o/r/releases/download/v%2F1/a%20b%20%281%29.txt")
	reached := int64(0)
	next := func(w http.ResponseWriter, r *http.Request) {
		reached = contenthost.SignedUser(r.Context())
		served(w, r)
	}
	assert.Equal(t, http.StatusOK, call(http.MethodGet, u.RequestURI(), nil, next).Code)
	assert.Equal(t, int64(7), reached)
	for _, path := range []string{"/o/r/releases/download/v%2F2/a%20b%20%281%29.txt", "/o/r/releases/download/v%2F1/other.txt"} {
		reached = 0
		concealed(t, call(http.MethodGet, path+"?"+u.RawQuery, nil, next), path)
		assert.Zero(t, reached, path)
	}

	// a release of a repository in a nested group (D24 (f))
	grouptree.Replace([]grouptree.Node{{OrgID: 23, ParentID: 3, Segment: "sub", Depth: 2}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	nested := signed("/org3/sub/r/releases/download/v1/a.txt")
	uid, err := contenthost.Verify(nested.EscapedPath(), nested.Query(), time.Now())
	require.NoError(t, err)
	assert.Equal(t, int64(7), uid)
}

// interimRecorder records every status the host rule passes on, informational ones included; httptest.ResponseRecorder
// alone keeps only one code.
type interimRecorder struct {
	*httptest.ResponseRecorder
	codes []int
}

func (r *interimRecorder) WriteHeader(code int) {
	r.codes = append(r.codes, code)
	if code >= http.StatusOK {
		r.ResponseRecorder.WriteHeader(code)
	}
}

func TestContentHostForwardsNoInformationalAnswer(t *testing.T) { // A-295, D8, D20
	configure(t)
	send := func(path string, final int) *interimRecorder {
		resp := &interimRecorder{ResponseRecorder: httptest.NewRecorder()}
		req := httptest.NewRequest(http.MethodGet, "http://"+contentHost+path, nil)
		TakeSignature(HostRule(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			h := w.Header()
			h.Set("Set-Cookie", "s=1")
			h.Set("Link", "</o/r/raw/branch/main/b>; rel=preload")
			w.WriteHeader(http.StatusContinue)
			w.WriteHeader(http.StatusProcessing)
			w.WriteHeader(http.StatusEarlyHints)
			h.Set("Content-Type", "text/html")
			h.Set("Content-Disposition", "inline; filename=a")
			w.WriteHeader(final)
		}))).ServeHTTP(resp, req)
		return resp
	}
	for _, path := range []string{"/o/r/raw/branch/main/a", "/o/r/attachments/u"} {
		resp := send(path, http.StatusOK)
		assert.Equal(t, []int{http.StatusOK}, resp.codes, path)
		assert.Empty(t, resp.Header().Values("Set-Cookie"), path)
		assert.Equal(t, contenthost.SandboxPolicy, resp.Header().Get("Content-Security-Policy"), path)
		assert.Equal(t, "no-referrer", resp.Header().Get("Referrer-Policy"), path)
	}
	resp := send("/o/r/attachments/u", http.StatusForbidden)
	assert.Equal(t, []int{http.StatusNotFound}, resp.codes)
	concealed(t, resp.ResponseRecorder, "a refusal after informational answers stays the fixed 404")
}

// A-296, #3: the host rule marks the raw file route of a repository, read from the routed path after the group-tree
// rewrite; no other content path and no request of the main host is marked.
func TestHostRuleMarksOnlyRepositoryRaw(t *testing.T) {
	configure(t)
	marked := func(host, target, routed string) bool {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+target, nil)
		if routed != "" {
			chiCtx := chi.NewRouteContext()
			chiCtx.RoutePath = routed
			req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, chiCtx))
		}
		raw := false
		TakeSignature(HostRule(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw = contenthost.RawHTML(r, "a.html")
			served(w, r)
		}))).ServeHTTP(httptest.NewRecorder(), req)
		return raw
	}
	for _, p := range []string{
		"/o/r/raw/branch/main/a.html", "/o/r/raw/tag/v1/a.html", "/o/r/raw/commit/abc/a.html", "/o/r/raw/blob/abc",
	} {
		assert.True(t, marked(contentHost, p, ""), p)
	}
	for _, p := range []string{
		"/o/r/media/branch/main/a.html", "/o/r/render/branch/main/a.html", "/o/r/wiki/raw/a.html", "/attachments/u",
		"/o/r/attachments/u", "/o/r/issues/1/attachments/u", "/o/r/pulls/1/attachments/u", "/o/r/releases/attachments/u",
		"/o/r/releases/download/v1/a.html",
	} {
		assert.False(t, marked(contentHost, p, ""), p)
	}
	assert.False(t, marked("example.test", "/o/r/raw/branch/main/a.html", ""), "main host")
	// the routed path decides, not the address the browser sent
	assert.True(t, marked(contentHost, "/old/sub/repo/raw/branch/main/a.html", "/org3/repo/raw/branch/main/a.html"), "moved group")
	assert.False(t, marked(contentHost, "/o/r/raw/branch/main/a.html", "/o/r/wiki/raw/a.html"), "routed to the wiki")
	assert.False(t, marked(contentHost, "/o/r/raw/branch/main/a.html", "/o/r/media/branch/main/a.html"), "routed to media")
}
