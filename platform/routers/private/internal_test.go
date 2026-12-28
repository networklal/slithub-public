// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package private

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/internaltoken"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthInternal(t *testing.T) {
	const secret = "test-internal-secret-value"
	defer test.MockVariableValue(&setting.InternalToken, secret)()
	h := authInternal(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	do := func(path, header string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if header != "" {
			req.Header.Set("X-Gitea-Internal-Auth", header)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// a Debug level capture: test.NewLogChecker records Info and above only
	lc := &test.LogChecker{}
	lc.EventWriterBaseImpl = log.NewEventWriterBase("test-auth-internal", "test-log-checker", log.WriterMode{Level: log.DEBUG})
	logger := log.GetManager().GetLogger(log.DEFAULT)
	logger.AddWriters(lc)
	defer func() { _ = logger.RemoveWriter("test-auth-internal") }()
	garbage := "Bearer garbage-header-value-xyz"
	lc.Filter("Forbidden attempt to access internal url /refused", secret, "garbage-header-value-xyz").StopMark("/stop-mark")

	signed, err := internaltoken.Sign(time.Now())
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, do("/ok", "Bearer "+signed).Code)

	for _, header := range []string{"Bearer " + secret, garbage, signed, ""} {
		rec := do("/refused", header)
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Equal(t, "Forbidden", strings.TrimSpace(rec.Body.String()))
	}
	do("/stop-mark", garbage)

	filtered, stopped := lc.Check(5 * time.Second)
	assert.True(t, stopped)
	assert.True(t, filtered[0], "refusal is logged with the path")
	assert.False(t, filtered[1], "the secret is never logged")
	assert.False(t, filtered[2], "a header value is never logged")
}
