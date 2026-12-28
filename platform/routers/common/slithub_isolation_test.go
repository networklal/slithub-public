// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package common // slithub: BR-ADMIN-08-011

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/contenthost"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type s50LogCapture struct {
	*log.EventWriterBaseImpl

	mu   sync.Mutex
	text strings.Builder
}

func (c *s50LogCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.text.Write(p)
}

func (c *s50LogCapture) Close() error { return nil }

func (c *s50LogCapture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.text.String()
}

// TestProtocolMiddlewaresKeepSignatureOut (contract S50 D9a) drives the real middleware chain with the access log on:
// no signature reaches the access log, neither from the address nor from the Referer, nor the address of a moved group.
func TestProtocolMiddlewaresKeepSignatureOut(t *testing.T) {
	cfg, err := setting.NewConfigProviderFromData("[server]\nSLITHUB_CONTENT_HOST = content.example.test\n")
	require.NoError(t, err)
	t.Cleanup(test.MockVariableValue(&setting.CfgProvider, cfg))
	t.Cleanup(test.MockVariableValue(&setting.AppDomain, "example.test"))
	t.Cleanup(test.MockVariableValue(&setting.AppURL, "http://example.test/"))
	t.Cleanup(test.MockVariableValue(&setting.AppSubURL, ""))
	t.Cleanup(test.MockVariableValue(&setting.SecretKey, "unit test key, not a secret"))
	t.Cleanup(test.MockVariableValue(&setting.Log.AccessLogTemplate,
		`"{{.Ctx.Req.Method}} {{.Ctx.Req.URL.RequestURI}} {{.Ctx.Req.RequestURI}}" {{.ResponseWriter.Status}} "{{.Ctx.Req.Referer}}"`))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySecuritySubdomainIsolation, Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })
	grouptree.Replace(nil, map[int64]string{3: "org3"}, []grouptree.Redirect{{LowerOldPath: "old/sub", OrgID: 3}})
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })

	// the writer comes first: ProtocolMiddlewares asks whether the access log is on while it builds the chain
	capture := &s50LogCapture{EventWriterBaseImpl: log.NewEventWriterBase("s50-capture", "dummy", log.WriterMode{Level: log.INFO, Flags: log.FlagsFromBits(0)})}
	capture.Base().OutputWriteCloser = capture
	logger := log.GetManager().GetLogger("access")
	logger.AddWriters(capture)
	t.Cleanup(func() { _ = logger.RemoveWriter("s50-capture") })

	var location string
	r := web.NewRouter()
	r.BeforeRouting(ProtocolMiddlewares()...)
	r.Get("/*", func(w http.ResponseWriter, req *http.Request) {
		if moved := grouptree.MovedFrom(req.Context()); moved != nil {
			location = moved.Location
		}
		w.WriteHeader(http.StatusOK)
	})

	const path = "/old/sub/repo/raw/branch/main/a"
	for i, c := range []struct {
		host, query, referer string
	}{
		{"example.test", "sl_s=x&sl_u=2", "http://example.test/p?sl_s=x"},
		{"content.example.test", contenthost.Sign(path, 2, time.Now()).Encode(), "http://example.test/p?sl%5Fs=x"},
		{"example.test", "", "http://example.test/p?sl_e=1"},
	} {
		marker := "case=" + string(rune('a'+i))
		query := marker
		if c.query != "" {
			query += "&" + c.query
		}
		location = ""
		req := httptest.NewRequest(http.MethodGet, "http://"+c.host+path+"?"+query, nil)
		req.Header.Set("Referer", c.referer)
		r.ServeHTTP(httptest.NewRecorder(), req)

		assert.Eventually(t, func() bool { return strings.Contains(capture.String(), marker) }, 5*time.Second, 10*time.Millisecond, "the access log line of case %d", i)
		assert.Contains(t, location, marker, "the moved group of case %d", i)
		assert.NotContains(t, location, "sl_", "case %d", i)
	}
	assert.NotContains(t, capture.String(), "sl_")
	assert.NotContains(t, capture.String(), "sl%5F")
}
