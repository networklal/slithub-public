// Copyright 2023 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package context

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
)

func TestRemoveSessionCookieHeader(t *testing.T) {
	w := httptest.NewRecorder()
	w.Header().Add("Set-Cookie", (&http.Cookie{Name: setting.SessionConfig.CookieName, Value: "foo"}).String())
	w.Header().Add("Set-Cookie", (&http.Cookie{Name: "other", Value: "bar"}).String())
	assert.Len(t, w.Header().Values("Set-Cookie"), 2)
	removeSessionCookieHeader(w)
	assert.Len(t, w.Header().Values("Set-Cookie"), 1)
	assert.Contains(t, "other=bar", w.Header().Get("Set-Cookie"))
}

func TestServerErrorFetchActionRespondsJSON(t *testing.T) {
	req, _ := http.NewRequest(http.MethodPost, "/", nil)
	req.Header.Add("X-Gitea-Fetch-Action", "1")
	resp := httptest.NewRecorder()
	ctx := NewWebContext(NewBaseContextForTest(t, resp, req), nil, nil)
	ctx.ServerError("test", errors.New("boom"))
	assert.Equal(t, http.StatusInternalServerError, resp.Code)
	assert.Contains(t, resp.Header().Get("Content-Type"), "application/json")
	assert.JSONEq(t, `{"errorMessage":"test, error: boom","renderFormat":"text"}`, resp.Body.String())
}

func TestRedirectToCurrentSite(t *testing.T) {
	defer test.MockVariableValue(&setting.AppURL, "http://localhost:3000/sub/")()
	defer test.MockVariableValue(&setting.AppSubURL, "/sub")()
	cases := []struct {
		location string
		want     string
	}{
		{"/", "/sub/"},
		{"http://localhost:3000/sub?k=v", "http://localhost:3000/sub?k=v"},
		{"http://other", "/sub/"},
	}
	for _, c := range cases {
		t.Run(c.location, func(t *testing.T) {
			req := &http.Request{URL: &url.URL{Path: "/"}}
			resp := httptest.NewRecorder()
			base := NewBaseContextForTest(t, resp, req)
			ctx := NewWebContext(base, nil, nil)
			ctx.RedirectToCurrentSite(c.location)
			redirect := test.RedirectURL(resp)
			assert.Equal(t, c.want, redirect)
		})
	}
}

func TestAppFullLink(t *testing.T) {
	defer test.MockVariableValue(&setting.AppURL, "https://gitea.example.com/sub/")()
	defer test.MockVariableValue(&setting.AppSubURL, "/sub")()
	defer test.MockVariableValue(&setting.PublicURLDetection, setting.PublicURLNever)()

	req := httptest.NewRequest(http.MethodGet, "https://gitea.example.com/sub/", nil)
	tmplCtx := NewTemplateContext(reqctx.NewRequestContextForTest(t), req)

	assert.Equal(t, "https://gitea.example.com/sub", string(tmplCtx.AppFullLink()))
	assert.Equal(t, "https://gitea.example.com/sub/user/repo", string(tmplCtx.AppFullLink("user/repo")))
	assert.Equal(t, "https://gitea.example.com/sub/user/repo", string(tmplCtx.AppFullLink("/user/repo")))
}

func TestHeadMetaContentSecurityPolicy(t *testing.T) {
	tmplCtx := NewTemplateContext(reqctx.NewRequestContextForTest(t), nil)
	nonce := tmplCtx.CspScriptNonce()
	defer test.MockVariableValue(&setting.LFS.Storage, nil)()                                                                                                                                                                                                                    // slithub: BR-ADMIN-08-003
	assert.Equal(t, `<meta http-equiv="Content-Security-Policy" content="default-src 'self' data: blob:;img-src * data: blob:;media-src * data: blob:;script-src 'self' 'nonce-`+nonce+`';style-src 'self' 'unsafe-inline';">`, string(tmplCtx.HeadMetaContentSecurityPolicy())) // slithub: BR-ADMIN-08-003
	t.Run("assets on another host", func(t *testing.T) {                                                                                                                                                                                                                         // slithub: BR-ADMIN-08-003
		defer test.MockVariableValue(&setting.StaticURLPrefix, "https://cdn.example.com/sub")()                  // slithub: BR-ADMIN-08-003
		assert.Contains(t, WebContentSecurityPolicy(nonce), "script-src 'self' https://cdn.example.com 'nonce-") // slithub: BR-ADMIN-08-003
		assert.Contains(t, WebContentSecurityPolicy(nonce), "default-src 'self' https://cdn.example.com data:")  // slithub: BR-ADMIN-08-003
	}) // slithub: BR-ADMIN-08-003
	t.Run("captcha of another company", func(t *testing.T) { // slithub: BR-ADMIN-08-003
		defer test.MockVariableValue(&setting.Service.EnableCaptcha, true)()        // slithub: BR-ADMIN-08-003
		defer test.MockVariableValue(&setting.Service.CaptchaType, "hcaptcha")()    // slithub: BR-ADMIN-08-003
		assert.Contains(t, WebContentSecurityPolicy(nonce), "default-src * data:")  // slithub: BR-ADMIN-08-003
		assert.Contains(t, WebContentSecurityPolicy(nonce), "script-src * 'nonce-") // slithub: BR-ADMIN-08-003
		assert.Contains(t, WebContentSecurityPolicy(nonce), "style-src * ")         // slithub: BR-ADMIN-08-003
	}) // slithub: BR-ADMIN-08-003
	t.Run("direct LFS storage", func(t *testing.T) { // slithub: BR-ADMIN-08-003
		storage := &setting.Storage{Type: setting.MinioStorageType}                      // slithub: BR-ADMIN-08-003
		storage.MinioConfig.ServeDirect = true                                           // slithub: BR-ADMIN-08-003
		defer test.MockVariableValue(&setting.LFS.Storage, storage)()                    // slithub: BR-ADMIN-08-003
		assert.Contains(t, WebContentSecurityPolicy(nonce), "default-src * data:")       // slithub: BR-ADMIN-08-003
		assert.Contains(t, WebContentSecurityPolicy(nonce), "script-src 'self' 'nonce-") // slithub: BR-ADMIN-08-003
		assert.Contains(t, WebContentSecurityPolicy(nonce), "style-src 'self' ")         // slithub: BR-ADMIN-08-003
	}) // slithub: BR-ADMIN-08-003
	assert.False(t, strings.ContainsAny(WebContentSecurityPolicy(nonce), `"<>&`))
	defer test.MockVariableValue(&setting.Security.ContentSecurityPolicyGeneral, "unset")()
	assert.Empty(t, tmplCtx.HeadMetaContentSecurityPolicy())
}
