// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting // slithub: BR-MIG-01-007

import (
	"testing"

	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSlithubGithubOAuthSettings(t *testing.T) {
	defer test.MockVariableValue(&Migrations)()
	load := func(ini string) string {
		cfg, err := NewConfigProviderFromData("[migrations]\n" + ini)
		require.NoError(t, err)
		loadMigrationsFrom(cfg)
		return Migrations.SlithubGithubOAuthURL
	}
	const app = "SLITHUB_GITHUB_OAUTH_CLIENT_ID=a\nSLITHUB_GITHUB_OAUTH_CLIENT_SECRET=b\n"
	assert.Equal(t, "https://github.com", load(app))
	assert.Equal(t, "http://source.example:8090", load(app+"SLITHUB_GITHUB_OAUTH_URL=http://source.example:8090/"))
	assert.Empty(t, load(""))
	assert.Empty(t, load("SLITHUB_GITHUB_OAUTH_CLIENT_ID=a"))
	assert.Empty(t, load("SLITHUB_GITHUB_OAUTH_CLIENT_SECRET=b"))
	for _, bad := range []string{"ftp://x.example", "https://", "https://x.example/path", "https://x.example?q=1", "https://u@x.example", "x.example"} {
		assert.Empty(t, load(app+"SLITHUB_GITHUB_OAUTH_URL="+bad), bad)
	}
}
