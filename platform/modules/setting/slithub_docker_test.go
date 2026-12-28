// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Both images write an app.ini with self-registration closed (BR-ADMIN-04-006).
func TestDockerSetupClosesRegistration(t *testing.T) {
	for _, file := range []string{"../../docker/root/etc/s6/gitea/setup", "../../docker/rootless/usr/local/bin/docker-setup.sh"} {
		script, err := os.ReadFile(file)
		require.NoError(t, err)
		assert.Contains(t, string(script), "DISABLE_REGISTRATION=${DISABLE_REGISTRATION:-true} \\", file)
	}
}
