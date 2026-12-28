// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package logfmt_test

import (
	"strings"
	"testing"

	"gitea.dev/modules/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEnvLines feeds the lane [log] lines of slithub_api and the p3.set1 LANE-SET to EnvironmentToConfig (C5 section 6).
func TestEnvLines(t *testing.T) {
	cfg, err := setting.NewConfigProviderFromData("")
	require.NoError(t, err)
	setting.EnvironmentToConfig(cfg, []string{
		"GITEA__log__logger_0X2E_slithub_api_0X2E_MODE=slithub_api",
		"GITEA__log_0X2E_slithub_api__MODE=file",
		"GITEA__log_0X2E_slithub_api__FILE_NAME=api.log",
		"GITEA__log_0X2E_slithub_api__SLITHUB_JSON=true",
		"GITEA__log_0X2E_slithub_fwd1__MODE=conn",
		"GITEA__log_0X2E_slithub_fwd1__PROTOCOL=tcp",
		"GITEA__log_0X2E_slithub_fwd1__ADDR=127.0.0.1:9",
		"GITEA__log_0X2E_slithub_fwd1__RECONNECT=true",
		"GITEA__log__logger_0X2E_slithub_api_0X2E_MODE=slithub_api,slithub_fwd1",
	})
	assert.Equal(t, "slithub_api,slithub_fwd1", cfg.Section("log").Key("logger.slithub_api.MODE").String())
	assert.Equal(t, "file", cfg.Section("log.slithub_api").Key("MODE").String())
	assert.True(t, cfg.Section("log.slithub_api").Key("SLITHUB_JSON").MustBool(false))
	for _, sec := range cfg.Sections() {
		for _, k := range sec.Keys() {
			assert.False(t, strings.Contains(k.Name(), "__"), "%s %s", sec.Name(), k.Name())
		}
	}
}
