// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package obs

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/logfmt"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRequestLine(t *testing.T) {
	for p, want := range map[string]string{
		"/api/v1/version":           "api",
		"/api/graphql":              "api",
		"/api/healthz":              "",
		"/u/r.git/info/refs":        "git",
		"/u/r.git/git-receive-pack": "git",
		"/u/r/git-upload-pack":      "git",
		"/user/login":               "web",
		"/":                         "web",
		"/assets/css/index.css":     "web",
	} {
		assert.Equal(t, want, classify(p), p)
	}
	defer test.MockVariableValue(&setting.Log.RequestIDHeaders, []string{"X-Request-ID", "Cf-Ray"})()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/version?token=secret", nil)
	req.Header.Set("Cf-Ray", strings.Repeat("a", 100))
	assert.Equal(t, strings.Repeat("a", 40), requestID(req), "cut to logs.request_id_max_bytes")
	req.Header.Set("X-Request-ID", "bad\x01id")
	assert.Len(t, requestID(req), 40, "a non-printable header is skipped")
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	id := requestID(req)
	assert.Len(t, id, 16, "2 x logs.request_id_random_bytes hex characters")
	assert.Equal(t, "5xx", statusClass(503))

	req = httptest.NewRequest(http.MethodGet, "/api/v1/version?token=secret", nil)
	req.Header.Set("X-Request-ID", "c5-1")
	req.Header.Set("User-Agent", strings.Repeat("u", 300))
	rec := httptest.NewRecorder()
	RequestLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })).ServeHTTP(rec, req)
	assert.Equal(t, "c5-1", rec.Header().Get("X-Request-ID"))
	assert.Equal(t, http.StatusTeapot, rec.Code)
}

func TestLogPathMasksArtifactSignature(t *testing.T) {
	assert.Equal(t, "/-/actions/artifacts/5/1700000000/[redacted]/f.txt", logPath("/-/actions/artifacts/5/1700000000/abc/f.txt"))
	assert.Equal(t, "/user/login", logPath("/user/login"))
	defer test.MockVariableValue(&setting.AppSubURL, "/sub")()
	assert.Equal(t, "/sub/-/actions/artifacts/5/1/[redacted]/f.txt", logPath("/sub/-/actions/artifacts/5/1/abc/f.txt"))
}

// TestRequestLogRedactsInvitationToken: X15-03 (D-137, BR-ORG-02-005) the slithub_web line never holds the
// invitation token of /repo/invite/{token} or /org/invite/{token}.
func TestRequestLogRedactsInvitationToken(t *testing.T) {
	const writerName = "x15-request-test"
	buf := &lockedBuffer{}
	w := log.NewEventWriterBase(writerName, "test", log.WriterMode{Level: log.INFO})
	w.FormatMessage = logfmt.Formatter(true)
	w.OutputWriteCloser = buf
	l := log.GetManager().GetLogger("slithub_web")
	l.AddWriters(w)
	t.Cleanup(func() { _ = l.RemoveWriter(writerName) })

	tok := strings.Repeat("Ab3_", 10) + "xyz"
	require.Len(t, tok, 43)
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	for _, c := range []struct{ method, path, want string }{
		{http.MethodGet, "/repo/invite/" + tok, "/repo/invite/[redacted]"},
		{http.MethodPost, "/org/invite/" + tok, "/org/invite/[redacted]"},
	} {
		RequestLog(ok).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(c.method, c.path, nil))
		var line string
		require.Eventually(t, func() bool {
			line = buf.String()
			return strings.Contains(line, c.want)
		}, 5*time.Second, 20*time.Millisecond, c.path)
		assert.Contains(t, line, `"path":"`+c.want+`"`)
		assert.NotContains(t, line, tok)
	}
	assert.Equal(t, "/u/r/commit/"+strings.Repeat("a", 40), logPath("/u/r/commit/"+strings.Repeat("a", 40)))
}
