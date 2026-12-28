// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package contenthost

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func configure(t *testing.T, on bool, ini string) {
	cfg, err := setting.NewConfigProviderFromData(ini)
	require.NoError(t, err)
	t.Cleanup(test.MockVariableValue(&setting.CfgProvider, cfg))
	t.Cleanup(test.MockVariableValue(&setting.AppDomain, "example.test"))
	t.Cleanup(test.MockVariableValue(&setting.AppURL, "https://example.test:8443/"))
	t.Cleanup(test.MockVariableValue(&setting.AppSubURL, ""))
	t.Cleanup(test.MockVariableValue(&setting.SecretKey, "unit test key, not a secret"))
	t.Cleanup(test.MockVariableValue(&setting.SessionConfig.Domain, ""))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySecuritySubdomainIsolation, Value: on}})
	t.Cleanup(func() { registry.Replace(nil) })
}

const hostINI = "[server]\nSLITHUB_CONTENT_HOST = content.example.test\n"

func get(dest string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/o/r/raw/branch/main/a.html", nil)
	if dest != "" {
		r.Header.Set("Sec-Fetch-Dest", dest)
	}
	return r
}

func TestInlineWhenOff(t *testing.T) {
	configure(t, false, hostINI)
	for _, dest := range []string{"", "document", "iframe"} {
		assert.True(t, Inline(get(dest)), dest)
	}
}

func TestMainOriginDispositionByFetchDest(t *testing.T) {
	configure(t, true, hostINI)
	for _, dest := range []string{"iframe", "embed", "object"} {
		assert.True(t, Inline(get(dest)), dest)
	}
	for _, dest := range []string{"", "document", "image", "video", "audio", "empty", "other"} {
		assert.False(t, Inline(get(dest)), dest)
	}
	marked := get("document")
	assert.True(t, Inline(marked.WithContext(WithContentHost(marked.Context()))), "the content host")
	forged := get("document")
	forged.Host = "content.example.test"
	assert.False(t, Inline(forged), "the host name alone, without the host rule, is not the content host")
}

func TestRenderFileTopLevelAttachmentWhenOn(t *testing.T) {
	configure(t, true, hostINI)
	render := func(dest, policy string) string {
		h := http.Header{}
		h.Add("Content-Security-Policy", policy)
		RenderDisposition(get(dest), h, "x.s50")
		return h.Get("Content-Disposition")
	}
	assert.Empty(t, render("iframe", "sandbox allow-scripts"))
	assert.Equal(t, "attachment; filename=x.s50", render("document", "sandbox allow-scripts"))
	assert.NotEmpty(t, render("iframe", "default-src 'self'"), "a renderer without sandbox")
	assert.NotEmpty(t, render("iframe", "sandbox allow-scripts allow-same-origin"), "a sandbox that keeps the origin")
}

func TestSignedURLBindsUserPathExpiry(t *testing.T) {
	configure(t, true, hostINI)
	now := time.Unix(1_900_000_000, 0)
	q := Sign("/o/r/raw/branch/main/a(1).html", 7, now)
	uid, err := Verify("/o/r/raw/branch/main/a%281%29.html", q, now)
	require.NoError(t, err, "another spelling of the same path")
	assert.Equal(t, int64(7), uid)
	for _, key := range []string{ParamUser, ParamExpires} {
		changed := url.Values{ParamUser: q[ParamUser], ParamExpires: q[ParamExpires], ParamSignature: q[ParamSignature]}
		changed.Set(key, q.Get(key)+"1")
		_, err = Verify("/o/r/raw/branch/main/a(1).html", changed, now)
		assert.ErrorIs(t, err, ErrBadSignature, key)
	}
}

func TestSignedURLRefusesChangedPathAndExpired(t *testing.T) {
	configure(t, true, hostINI)
	now := time.Unix(1_900_000_000, 0)
	q := Sign("/o/r/raw/branch/main/a.html", 7, now)
	for _, p := range []string{"/o/r/raw/branch/main/b.html", "/o/r/raw/branch/main%2Fa.html", "/o/r2/raw/branch/main/a.html"} {
		_, err := Verify(p, q, now)
		assert.ErrorIs(t, err, ErrBadSignature, p)
	}
	_, err := Verify("/o/r/raw/branch/main/a.html", q, now.Add(signedLinkLifetime))
	assert.ErrorIs(t, err, ErrExpired)
}

func TestContentURLKeepsSchemeAndPort(t *testing.T) {
	configure(t, true, hostINI)
	ctx, done := reqctx.NewRequestContext(t.Context(), "test")
	defer done()
	want := "https://content.example.test:8443/o/r/raw/branch/main/a.html"
	assert.Equal(t, want, URL(ctx, "/o/r/raw/branch/main/a.html"), "an anonymous viewer: unsigned")
	assert.Equal(t, "https://content.example.test:8443/attachments/u", URL(ctx, "http://evil.test/attachments/u"))
	assert.Equal(t, "/o/r/src/branch/main/a.html", URL(ctx, "/o/r/src/branch/main/a.html"), "not a content path")

	reqctx.GetRequestDataStore(ctx).GetData()["SignedUserID"] = int64(7)
	u, err := url.Parse(URL(ctx, "/o/r/raw/branch/main/a.html"))
	require.NoError(t, err)
	uid, err := Verify(u.EscapedPath(), u.Query(), time.Now())
	require.NoError(t, err)
	assert.Equal(t, int64(7), uid)
}

// certificate writes a self-signed certificate for names and returns its path.
func certificate(t *testing.T, notAfter time.Time, names ...string) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "s50 test"},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: notAfter, DNSNames: names,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "cert.pem")
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	return filepath.ToSlash(file)
}

func TestCheckNeedsWildcard(t *testing.T) {
	later := time.Now().Add(time.Hour)
	check := func(file string) error {
		configure(t, true, hostINI+"SLITHUB_ISOLATION_CERT_FILE = "+file+"\n")
		return Check()
	}
	require.NoError(t, check(certificate(t, later, "*.example.test")))
	assert.ErrorContains(t, check(certificate(t, later, "content.example.test")), "does not hold the wildcard name *.example.test")
	assert.ErrorContains(t, check(certificate(t, time.Now().Add(-time.Hour), "*.example.test")), "the certificate has expired")
	assert.ErrorContains(t, check("/no/such/file"), "cannot be read")
	configure(t, true, "")
	err := Check()
	assert.ErrorContains(t, err, "rule subdomain_isolation: ")
	assert.ErrorContains(t, err, "SLITHUB_ISOLATION_CERT_FILE is not set; no content host: SLITHUB_CONTENT_HOST is not set")
}

func TestCheckRefusesCookieDomainCoveringContentHost(t *testing.T) {
	file := certificate(t, time.Now().Add(time.Hour), "*.example.test")
	configure(t, true, hostINI+"SLITHUB_ISOLATION_CERT_FILE = "+file+"\n")
	for _, domain := range []string{".example.test", "content.example.test"} {
		setting.SessionConfig.Domain = domain
		assert.ErrorContains(t, Check(), "covers the content host", domain)
	}
}

func TestCheckRefusesContentHostOutsideDomain(t *testing.T) {
	const link = "/o/r/raw/branch/main/a.html"
	ctx, done := reqctx.NewRequestContext(t.Context(), "test")
	defer done()
	reqctx.GetRequestDataStore(ctx).GetData()["SignedUserID"] = int64(7)

	for _, host := range []string{
		"example.test", "content.other.test", "notexample.test",
		"content/path.example.test", "content:port.example.test", "bad_label.example.test",
		".content.example.test", "content..example.test", "-content.example.test", "content-.example.test",
		"\u212A.example.test", strings.Repeat("a", 64) + ".example.test",
		strings.Repeat(strings.Repeat("a", 63)+".", 4) + "example.test",
	} {
		configure(t, true, "[server]\nSLITHUB_CONTENT_HOST = "+host+"\n")
		assert.ErrorContains(t, Check(), "is not a subdomain of example.test", host)
		assert.Empty(t, Host(), host)
		assert.False(t, IsContentHost(get("")), host)
		assert.Nil(t, Base(), host)
		assert.True(t, URL(ctx, link) == link, "invalid host must keep the original link: %q", host)
	}
}

func TestCheckAllowsNestedContentHostname(t *testing.T) {
	file := certificate(t, time.Now().Add(time.Hour), "*.example.test")
	configure(t, true, "[server]\nSLITHUB_CONTENT_HOST = Static-1.Nested.Example.Test\nSLITHUB_ISOLATION_CERT_FILE = "+file+"\n")
	require.NoError(t, Check())
	assert.Equal(t, "static-1.nested.example.test", Host())
	assert.Equal(t, "https://static-1.nested.example.test:8443/o/r/raw/branch/main/a.html", URL(t.Context(), "/o/r/raw/branch/main/a.html"))
}

func TestCheckRefusesInstanceWithoutDomain(t *testing.T) {
	file := certificate(t, time.Now().Add(time.Hour), "*.example.test")
	for _, host := range []string{"127.0.0.1", "::1", "10.0.0.7.", "127.1", "0x7f.0x1"} {
		configure(t, true, hostINI+"SLITHUB_ISOLATION_CERT_FILE = "+file+"\n")
		setting.AppDomain = host
		assert.ErrorContains(t, Check(), "needs a domain name", host)
	}
	configure(t, true, "[server]\nSLITHUB_CONTENT_HOST = content.localhost\nSLITHUB_ISOLATION_CERT_FILE = "+certificate(t, time.Now().Add(time.Hour), "*.localhost")+"\n")
	setting.AppDomain, setting.AppURL = "localhost", "https://localhost/"
	assert.NoError(t, Check(), "a single-label name stays accepted")
}
