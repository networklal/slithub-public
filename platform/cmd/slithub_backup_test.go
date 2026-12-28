// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd // slithub: BR-ADMIN-06-011

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBackupAndRestoreCommandsListed(t *testing.T) {
	app := NewMainApp(AppVersion{})
	out := &strings.Builder{}
	app.Writer = out
	require.NoError(t, app.Run(t.Context(), []string{"gitea", "--help"}))
	assert.Regexp(t, regexp.MustCompile(`(?m)^\s+backup\s`), out.String())
	assert.Regexp(t, regexp.MustCompile(`(?m)^\s+restore\s`), out.String())
	out.Reset()
	app = NewMainApp(AppVersion{})
	app.Writer = out
	require.NoError(t, app.Run(t.Context(), []string{"gitea", "restore", "--help"}))
	assert.Contains(t, out.String(), "version")
}

func TestBackupFromRemoteWithoutTarget(t *testing.T) { // slithub: BR-ADMIN-06-008
	cfg, err := setting.NewConfigProviderFromData("")
	require.NoError(t, err)
	defer test.MockVariableValue(&setting.CfgProvider, cfg)()
	f := filepath.Join(t.TempDir(), "x.zip")
	err = newSlithubBackupCommand().Run(t.Context(), []string{"backup", "-f", f, "--from-remote", "y"})
	assert.ErrorContains(t, err, "rule remote")
	_, serr := os.Stat(f)
	assert.ErrorIs(t, serr, os.ErrNotExist)
}
