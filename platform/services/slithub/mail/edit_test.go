// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build !windows

package mail

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/mailcred"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// editEnv prepares the audit tables and a configuration directory; it returns the directory.
func editEnv(t *testing.T) string {
	prepareAudit(t)
	dir := t.TempDir()
	t.Cleanup(test.MockVariableValue(&setting.CustomConf, filepath.Join(dir, "app.ini")))
	t.Cleanup(test.MockVariableValue(&setting.SecretKey, "key-a"))
	return dir
}

func onlyCredentialFile(t *testing.T, dir string) {
	left, _ := os.ReadDir(dir)
	for _, e := range left {
		assert.Equal(t, mailcred.FileName, e.Name(), "temporary and .new files removed")
	}
}

func TestEdit(t *testing.T) {
	dir := editEnv(t)
	path := mailcred.Path(setting.CustomConf)
	run := func(editor string) (string, error) {
		var out, errOut bytes.Buffer
		err := Edit(t.Context(), editor, nil, &out, &errOut)
		return out.String(), err
	}

	out, err := run(`sed -i -e s/^USER=.*/USER=relay-u/ -e s/^PASSWD=.*/PASSWD=relay-pw-x5/`) // secret-scan:fixture (dummy)
	require.NoError(t, err)
	assert.Contains(t, out, "mail-credentials: saved")
	assert.NotContains(t, out, "relay-pw-x5") // secret-scan:fixture (dummy)
	u, p, err := mailcred.Read(path, "key-a")
	require.NoError(t, err)
	assert.Equal(t, "relay-u", u)
	assert.Equal(t, "relay-pw-x5", p) // secret-scan:fixture (dummy)
	onlyCredentialFile(t, dir)

	out, err = run(`grep -q ^PASSWD=relay-pw-x5`) // secret-scan:fixture (dummy)
	require.NoError(t, err)
	assert.Contains(t, out, "mail-credentials: unchanged")

	before, _ := os.ReadFile(path)
	_, err = run(`false`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "editor failed, nothing changed")
	after, _ := os.ReadFile(path)
	assert.Equal(t, before, after)
	onlyCredentialFile(t, dir)

	_, err = run(`echo junk >>`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "line 3: expected USER= or PASSWD=")
	onlyCredentialFile(t, dir)
}

func TestEditFileInConfDir(t *testing.T) {
	dir := editEnv(t)
	marker := filepath.Join(t.TempDir(), "where")
	var out, errOut bytes.Buffer
	require.NoError(t, Edit(t.Context(), `f() { dirname "$1" > `+marker+`; }; f`, nil, &out, &errOut))
	got, err := os.ReadFile(marker)
	require.NoError(t, err)
	assert.Equal(t, dir, strings.TrimSpace(string(got)))
	assert.Contains(t, out.String(), "mail-credentials: unchanged")
}
