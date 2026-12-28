// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package common

import (
	"net/http"
	"net/http/httptest"
	"testing"

	system_model "gitea.dev/models/system"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/json"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/setting/config"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Maintenance mode blocks the snippet pages and Git routes although they live under "/-/" (BR-COLLAB-03-023).
func TestMaintenanceModeSnippets(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	opt := setting.Config().Instance.MaintenanceMode
	set := func(v setting.MaintenanceModeType) {
		buf, err := json.Marshal(v)
		require.NoError(t, err)
		require.NoError(t, system_model.SetSettings(t.Context(), map[string]string{opt.DynKey(): string(buf)}))
		config.GetDynGetter().InvalidateCache()
	}
	set(setting.MaintenanceModeType{AdminWebAccessOnly: true})
	defer set(setting.MaintenanceModeType{})

	handler := MaintenanceModeHandler()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	status := func(path string) int {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, nil)
		handler.ServeHTTP(w, req.WithContext(reqctx.NewRequestContextForTest(t)))
		return w.Code
	}
	for _, path := range []string{"/-/snippets", "/-/snippets/new", "/-/snippets/0123456789abcdef0123456789abcdef/git-receive-pack"} {
		assert.Equal(t, http.StatusServiceUnavailable, status(path), path)
	}
	assert.Equal(t, http.StatusOK, status("/-/admin"))
}
