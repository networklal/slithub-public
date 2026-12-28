// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build !windows

package mailcred

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testUser   = "relay-user-x1"
	testPasswd = "relay-pw-x1" // secret-scan:fixture (dummy)
)

func confIn(t *testing.T) string {
	dir := t.TempDir()
	conf := filepath.Join(dir, "app.ini")
	require.NoError(t, os.WriteFile(conf, []byte(""), 0o600))
	return conf
}

func TestWriteRead(t *testing.T) {
	conf := confIn(t)
	defer test.MockVariableValue(&setting.CustomConf, conf)()
	defer test.MockVariableValue(&setting.SecretKey, "key-a")()

	require.NoError(t, Write(testUser, testPasswd))
	raw, err := os.ReadFile(Path(conf))
	require.NoError(t, err)
	assert.False(t, json.Valid(raw), "not plain JSON")
	assert.NotContains(t, string(raw), testPasswd)
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(Path(conf))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	}
	u, p, err := Read(Path(conf), "key-a")
	require.NoError(t, err)
	assert.Equal(t, testUser, u)
	assert.Equal(t, testPasswd, p)
}

func TestReadWrongKey(t *testing.T) {
	conf := confIn(t)
	require.NoError(t, write(Path(conf), "key-a", testUser, testPasswd))
	u, p, err := Read(Path(conf), "key-b")
	require.Error(t, err)
	assert.Empty(t, u)
	assert.Empty(t, p)
	assert.NotContains(t, err.Error(), testPasswd)
}

func provider(t *testing.T, ini string) setting.ConfigProvider {
	cfg, err := setting.NewConfigProviderFromData(ini)
	require.NoError(t, err)
	return cfg
}

func TestMoveFromConfig(t *testing.T) {
	lc, cleanup := test.NewLogChecker(log.DEFAULT)
	defer cleanup()
	lc.Filter(testPasswd, testUser)

	const ini = "[security]\nSECRET_KEY = key-a\n[mailer]\nUSER = " + testUser + "\nPASSWD = " + testPasswd + "\n"

	t.Run("moves", func(t *testing.T) {
		conf := confIn(t)
		if runtime.GOOS != "windows" && os.Geteuid() == 0 {
			require.NoError(t, os.Chown(conf, 65534, 65534))
		}
		cfg := provider(t, ini)
		moved, err := MoveFromConfig(cfg, conf)
		require.NoError(t, err)
		assert.True(t, moved)
		assert.False(t, cfg.Section("mailer").HasKey("USER"))
		assert.False(t, cfg.Section("mailer").HasKey("PASSWD"))
		u, p, err := Read(Path(conf), "key-a")
		require.NoError(t, err)
		assert.Equal(t, testUser, u)
		assert.Equal(t, testPasswd, p)
		if runtime.GOOS != "windows" {
			a, _ := os.Stat(conf)
			b, _ := os.Stat(Path(conf))
			assert.Equal(t, a.Sys().(*syscall.Stat_t).Uid, b.Sys().(*syscall.Stat_t).Uid)
			assert.Equal(t, a.Sys().(*syscall.Stat_t).Gid, b.Sys().(*syscall.Stat_t).Gid)
		}
	})

	t.Run("existing file is kept", func(t *testing.T) {
		conf := confIn(t)
		require.NoError(t, write(Path(conf), "key-a", "other", "other-pw"))
		before, _ := os.ReadFile(Path(conf))
		cfg := provider(t, ini)
		moved, err := MoveFromConfig(cfg, conf)
		require.NoError(t, err)
		assert.True(t, moved)
		assert.False(t, cfg.Section("mailer").HasKey("PASSWD"))
		after, _ := os.ReadFile(Path(conf))
		assert.Equal(t, before, after)
	})

	t.Run("no key", func(t *testing.T) {
		conf := confIn(t)
		cfg := provider(t, "[mailer]\nUSER = "+testUser+"\nPASSWD = "+testPasswd+"\n") // secret-scan:fixture (dummy)
		moved, err := MoveFromConfig(cfg, conf)
		require.NoError(t, err)
		assert.True(t, moved)
		assert.False(t, cfg.Section("mailer").HasKey("USER"))
		_, err = os.Stat(Path(conf))
		assert.True(t, os.IsNotExist(err))
	})

	t.Run("nothing to move", func(t *testing.T) {
		moved, err := MoveFromConfig(provider(t, "[mailer]\nENABLED = true\n"), confIn(t))
		require.NoError(t, err)
		assert.False(t, moved)
	})

	filtered, _ := lc.Check(100 * time.Millisecond)
	assert.Equal(t, []bool{false, false}, filtered, "no credential value in the log")
}

func TestWithCredentials(t *testing.T) {
	conf := confIn(t)
	defer test.MockVariableValue(&setting.CustomConf, conf)()
	defer test.MockVariableValue(&setting.SecretKey, "key-a")()
	opts := &setting.Mailer{SMTPAddr: "localhost"}

	assert.Same(t, opts, WithCredentials(opts), "no file: unchanged")
	require.NoError(t, Write(testUser, testPasswd))
	got := WithCredentials(opts)
	assert.Equal(t, testUser, got.User)
	assert.Equal(t, testPasswd, got.Passwd)
	assert.Empty(t, opts.Passwd, "the original stays untouched")

	require.NoError(t, Write(testUser, "relay-pw-x2"))
	later := time.Now().Add(2 * time.Second)
	require.NoError(t, os.Chtimes(Path(conf), later, later))
	assert.Equal(t, "relay-pw-x2", WithCredentials(opts).Passwd)

	defer test.MockVariableValue(&setting.SecretKey, "key-b")()
	later = later.Add(time.Second)
	require.NoError(t, os.Chtimes(Path(conf), later, later))
	assert.Empty(t, WithCredentials(opts).Passwd, "wrong key: no credentials (D6)")
}
