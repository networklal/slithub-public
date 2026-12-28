// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/routers/web"
	slithub_web "gitea.dev/routers/web/slithub"
	"gitea.dev/services/contexttest"
	slithub_tlscert "gitea.dev/services/slithub/tlscert"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTLSPageAccess(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for method, path := range map[string][]string{
		http.MethodGet:  {"/-/admin/tls"},
		http.MethodPost: {"/-/admin/tls/certificate", "/-/admin/tls/csr", "/-/admin/tls/trust"},
	} {
		for _, p := range path {
			req := httptest.NewRequest(method, p, nil)
			req = req.WithContext(reqctx.NewRequestContextForTest(t))
			resp := httptest.NewRecorder()
			web.Routes().ServeHTTP(resp, req)
			assert.Equal(t, http.StatusSeeOther, resp.Code, p)
			assert.Contains(t, resp.Header().Get("Location"), "/user/login", p)

			ctx, rec := contexttest.MockContext(t, method+" "+p)
			contexttest.LoadUser(t, ctx, 2)
			slithub_web.AdminOnlyNotFound(ctx)
			assert.Equal(t, http.StatusNotFound, rec.Code, "member: %s", p)
		}
	}
}

func TestTLSPagePlainHTTP(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	dir := t.TempDir()
	t.Cleanup(test.MockVariableValue(&setting.Protocol, setting.HTTP))
	t.Cleanup(test.MockVariableValue(&setting.CertFile, filepath.Join(dir, "cert.pem")))
	t.Cleanup(test.MockVariableValue(&setting.KeyFile, filepath.Join(dir, "key.pem")))
	ctx, resp := contexttest.MockContext(t, "GET /-/admin/tls")
	contexttest.LoadUser(t, ctx, 1)
	slithub_web.TLSCertificates(ctx)
	require.Equal(t, http.StatusOK, resp.Code)
	info, ok := ctx.Data["TLS"].(*slithub_tlscert.Info)
	require.True(t, ok)
	assert.Equal(t, "http", info.Mode)
	page, err := os.ReadFile("../../../templates/slithub/admin/tls.tmpl")
	require.NoError(t, err)
	upload := strings.Index(string(page), `type="file"`)
	assert.Greater(t, upload, strings.Index(string(page), `{{else if eq .TLS.Mode "acme"}}`), "no file input in the plain HTTP branch")

	ctx, _ = contexttest.MockContext(t, "POST /-/admin/tls/certificate")
	contexttest.LoadUser(t, ctx, 1)
	slithub_web.TLSCertificatePost(ctx)
	assert.Contains(t, ctx.Data["TLSErrorCertificate"], "serves plain HTTP")
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, files)
}
