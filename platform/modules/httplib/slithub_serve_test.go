// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package httplib // slithub: BR-ADMIN-08-011

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gitea.dev/modules/setting"
	slithub_contenthost "gitea.dev/modules/slithub/contenthost"
	slithub_registry "gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/typesniffer"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServeUserContentAttachmentWhenOn(t *testing.T) {
	assert.Equal(t, serveHeaderCspDefault, slithub_contenthost.SandboxPolicy)
	slithub_registry.Replace([]slithub_registry.Value{{ScopeKind: slithub_registry.ScopeInstance, Key: slithub_registry.KeySecuritySubdomainIsolation, Value: true}})
	defer slithub_registry.Replace(nil)
	serve := func(dest string) http.Header {
		req := httptest.NewRequest(http.MethodGet, "/o/r/raw/branch/main/a.html", nil)
		if dest != "" {
			req.Header.Set("Sec-Fetch-Dest", dest)
		}
		resp := httptest.NewRecorder()
		ServeUserContentByReader(req, resp, -1, strings.NewReader("<h1>x</h1>"), ServeHeaderOptions{Filename: "a.html"})
		return resp.Header()
	}
	assert.True(t, strings.HasPrefix(serve("").Get("Content-Disposition"), "attachment"))
	framed := serve("iframe")
	assert.False(t, strings.HasPrefix(framed.Get("Content-Disposition"), "attachment"))
	assert.Equal(t, serveHeaderCspDefault, framed.Get("Content-Security-Policy"))
}

// A-296, #3: only .html text of the raw file route of a repository, marked by the host rule on a valid content host,
// answers as text/html in the sandbox; every other case keeps the upstream type.
func TestServeUserContentRawHTMLOnlyOnContentHost(t *testing.T) {
	const fixture = "<h1>s50</h1>" // the file of the #3 acceptance test
	// the fix does not depend on the subtype the upstream sniffer finds, only on the text family
	assert.True(t, typesniffer.DetectContentType([]byte(fixture)).IsText())
	assert.True(t, typesniffer.DetectContentType([]byte("s50")).IsText())

	configure := func(host string) {
		cfg, err := setting.NewConfigProviderFromData("[server]\nSLITHUB_CONTENT_HOST = " + host + "\n")
		require.NoError(t, err)
		setting.CfgProvider = cfg
	}
	t.Cleanup(test.MockVariableValue(&setting.CfgProvider))
	t.Cleanup(test.MockVariableValue(&setting.AppDomain, "example.test"))
	t.Cleanup(test.MockVariableValue(&setting.AppURL, "https://example.test/"))
	t.Cleanup(test.MockVariableValue(&setting.MimeTypeMap))
	on := func(v bool) {
		slithub_registry.Replace([]slithub_registry.Value{{ScopeKind: slithub_registry.ScopeInstance, Key: slithub_registry.KeySecuritySubdomainIsolation, Value: v}})
	}
	t.Cleanup(func() { slithub_registry.Replace(nil) })
	configure("content.example.test")
	on(true)

	type marks struct{ host, raw bool }
	contentRaw := marks{host: true, raw: true}
	serve := func(m marks, name, body, dest string) http.Header {
		req := httptest.NewRequest(http.MethodGet, "/o/r/raw/branch/main/"+name, nil)
		if dest != "" {
			req.Header.Set("Sec-Fetch-Dest", dest)
		}
		ctx := req.Context()
		if m.host {
			ctx = slithub_contenthost.WithContentHost(ctx)
		}
		if m.raw {
			ctx = slithub_contenthost.WithRaw(ctx)
		}
		resp := httptest.NewRecorder()
		ServeUserContentByReader(req.WithContext(ctx), resp, -1, strings.NewReader(body), ServeHeaderOptions{Filename: name})
		return resp.Header()
	}
	typeOf := func(h http.Header) string {
		return strings.SplitN(h.Get("Content-Type"), ";", 2)[0]
	}

	// positive: the fixture, and .html text the sniffer reads as plain text, in any letter case of the extension
	for _, c := range []struct{ name, body string }{{"page.html", fixture}, {"page.html", "s50"}, {"PAGE.HTML", fixture}} {
		h := serve(contentRaw, c.name, c.body, "")
		assert.Equal(t, "text/html", typeOf(h), c.name+" "+c.body)
		assert.Equal(t, serveHeaderCspDefault, h.Get("Content-Security-Policy"), c.name)
		assert.Equal(t, "nosniff", h.Get("X-Content-Type-Options"), c.name)
		assert.True(t, strings.HasPrefix(h.Get("Content-Disposition"), "inline"), c.name)
	}

	// negative: other names, binary and media content, and requests the host rule did not mark as content-host raw
	assert.Equal(t, "text/plain", typeOf(serve(contentRaw, "page.htm", fixture, "")), ".htm")
	assert.Equal(t, "text/plain", typeOf(serve(contentRaw, "page.txt", fixture, "")), ".txt")
	assert.Equal(t, "text/plain", typeOf(serve(contentRaw, "page.html.txt", fixture, "")), ".html.txt")
	assert.Equal(t, typesniffer.MimeTypeApplicationOctetStream, typeOf(serve(contentRaw, "page.html", "\x00\x01\x02\x03", "")), "binary")
	assert.Equal(t, "image/png", typeOf(serve(contentRaw, "page.html", "\x89PNG\r\n\x1a\n", "")), "media")
	assert.Equal(t, "text/plain", typeOf(serve(marks{host: true}, "page.html", fixture, "")), "attachment, media, render or wiki route")
	assert.Equal(t, "text/plain", typeOf(serve(marks{raw: true}, "page.html", fixture, "")), "raw mark without the content host")
	assert.Equal(t, "text/plain", typeOf(serve(marks{}, "page.html", fixture, "")), "main host")
	assert.Equal(t, "text/plain", typeOf(serve(marks{}, "page.html", fixture, "iframe")), "main host frame")

	// negative: an explicit MIME map entry wins as before
	setting.MimeTypeMap.Enabled, setting.MimeTypeMap.Map = true, map[string]string{".html": "text/plain"}
	assert.Equal(t, "text/plain", typeOf(serve(contentRaw, "page.html", fixture, "")), "explicit MIME map entry")
	setting.MimeTypeMap.Enabled, setting.MimeTypeMap.Map = false, nil

	// negative: the switch off, and a removed or invalid content host
	on(false)
	assert.Equal(t, "text/plain", typeOf(serve(contentRaw, "page.html", fixture, "")), "switch off")
	on(true)
	for _, host := range []string{"", "example.test", "content.other.test", "bad_label.example.test"} {
		configure(host)
		assert.Equal(t, "text/plain", typeOf(serve(contentRaw, "page.html", fixture, "")), "content host "+host)
	}
}
