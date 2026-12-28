// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package obs

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func bundleNames(t *testing.T, kind string) map[string]string {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	require.NoError(t, WriteBundle(t.Context(), admin, zw, kind, 0))
	require.NoError(t, zw.Close())
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	require.NoError(t, err)
	out := map[string]string{}
	for _, f := range zr.File {
		r, err := f.Open()
		require.NoError(t, err)
		b, _ := io.ReadAll(r)
		out[f.Name] = string(b)
	}
	return out
}

func TestBundleFiles(t *testing.T) {
	prepare(t)
	dir := t.TempDir()
	logDir := filepath.Join(dir, "log")
	require.NoError(t, os.MkdirAll(logDir, 0o700))
	for name, body := range map[string]string{
		"web.log": `{"path":"/x"}` + "\n", "app.log": "GET /x?token=abc\n", "audit.log": `{"action":"user_login"}` + "\n",
		"api.log.2026-01-01.001": "rotated\n", "gitea.log": "text\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(logDir, name), []byte(body), 0o600))
	}
	ini := filepath.Join(dir, "app.ini")
	require.NoError(t, os.WriteFile(ini, []byte("[database]\nHOST = db:5432\nPASSWD = s3cr3t\n[security]\nSECRET_KEY = k3y\nINTERNAL_TOKEN=t0k\n"), 0o600))
	defer test.MockVariableValue(&setting.Log.RootPath, logDir)()
	defer test.MockVariableValue(&setting.CustomConf, ini)()
	defer test.MockVariableValue(&setting.AppDataPath, dir)()

	std := bundleNames(t, kindStandard)
	for _, n := range []string{"logs/web.log", "logs/app.log", "config/app.ini", "health.json", "metrics.txt", "alerts.json", "settings.json", "manifest.json"} {
		assert.Contains(t, std, n)
	}
	for _, n := range []string{"logs/audit.log", "logs/rotated/api.log.2026-01-01.001", "disk.txt", "logs/gitea.log"} {
		assert.NotContains(t, std, n)
	}
	assert.Equal(t, "GET /x?token=[redacted]\n", std["logs/app.log"])
	assert.NotContains(t, std["config/app.ini"], "s3cr3t")
	assert.NotContains(t, std["config/app.ini"], "k3y")
	assert.NotContains(t, std["config/app.ini"], "t0k")
	assert.Contains(t, std["config/app.ini"], "HOST = db:5432")
	assert.Len(t, afters(t, ActionSupportBundleCreate), 1)

	ext := bundleNames(t, kindExtended)
	assert.Contains(t, ext, "logs/rotated/api.log.2026-01-01.001")
	assert.Contains(t, ext, "disk.txt")
	assert.NotContains(t, ext, "logs/rotated/audit.log")

	assert.ErrorIs(t, CheckBundle(kindExtended, 0), ErrExtendedCLIOnly)
	assert.EqualError(t, CheckBundle(kindStandard, 32), "rule days: days must be between 1 and 31")
	assert.NoError(t, CheckBundle(kindStandard, 0))
	release, ok := Acquire()
	require.True(t, ok)
	_, ok = Acquire()
	assert.False(t, ok, "one bundle at a time (409)")
	_, err := WriteBundleFile(t.Context(), false, 0, filepath.Join(dir, "b.zip"))
	assert.ErrorIs(t, err, ErrBusy)
	release()
	line, err := WriteBundleFile(t.Context(), true, 0, filepath.Join(dir, "b.zip"))
	require.NoError(t, err)
	assert.Contains(t, line, "support bundle written: "+filepath.Join(dir, "b.zip"))

	// pacing: at 64 KiB/s, 256 KiB need at least 3 s of reservation delay
	lim, now, delay := newLimiter(64), time.Now(), time.Duration(0)
	for range 4 {
		delay = max(delay, lim.ReserveN(now, bundleChunk).DelayFrom(now))
	}
	assert.GreaterOrEqual(t, delay, 3*time.Second)
}

func TestRedactIniRedisURL(t *testing.T) {
	out := RedactIni("[cache]\nHOST = redis://:pw@host:6379/0\n")
	assert.Contains(t, out, "redis://[redacted]@host:6379/0")
	assert.NotContains(t, out, ":pw@")
}

// TestWriteBundleRefusesNonAdmin: BR-ADMIN-07-019 #7 WriteBundle with a non-administrator doer returns not found.
func TestWriteBundleRefusesNonAdmin(t *testing.T) {
	prepare(t)
	dir := t.TempDir()
	defer test.MockVariableValue(&setting.Log.RootPath, dir)()
	defer test.MockVariableValue(&setting.AppDataPath, dir)()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	assert.ErrorIs(t, WriteBundle(t.Context(), user2, zw, kindStandard, 0), util.ErrNotExist)
	assert.ErrorIs(t, WriteBundle(t.Context(), nil, zw, kindStandard, 0), util.ErrNotExist)
	require.NoError(t, zw.Close())
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	require.NoError(t, err)
	assert.Empty(t, zr.File)
	assert.Empty(t, afters(t, ActionSupportBundleCreate))

	for _, u := range []*user_model.User{unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1}), user_model.NewCliUser()} {
		zw := zip.NewWriter(io.Discard)
		require.NoError(t, WriteBundle(t.Context(), u, zw, kindStandard, 0), u.Name)
		require.NoError(t, zw.Close())
	}
}
