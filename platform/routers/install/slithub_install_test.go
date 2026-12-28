// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package install // slithub: BR-IAM-03-023

import (
	"html"
	"net/http"
	"net/http/httptest"
	"testing"

	"gitea.dev/modules/translation"

	"github.com/stretchr/testify/assert"
)

// TestInstallAdminText: the page does not promise that a registrant becomes administrator.
func TestInstallAdminText(t *testing.T) {
	translation.InitLocales(t.Context())
	r := Routes()
	for _, lang := range []string{"", "de-DE"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Accept-Language", lang)
		r.ServeHTTP(w, req)
		body := html.UnescapeString(w.Body.String())
		assert.Contains(t, body, "gitea admin user create --admin")
		assert.NotContains(t, body, "will automatically become an administrator")
		assert.NotContains(t, body, "wird automatisch Administrator")
	}
}
