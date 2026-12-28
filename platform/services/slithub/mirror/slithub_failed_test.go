// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mirror

import (
	"net"
	"strconv"
	"testing"

	slithub_mirror_model "gitea.dev/models/slithub/mirror"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDetectFailureLogged(t *testing.T) {
	t.Cleanup(test.MockVariableValue(&setting.Migrations.AllowedHostList, "loopback"))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: slithub_egress.DestGit.Key(), Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })
	lines, cancel := test.NewLogLines(log.DEFAULT)
	defer cancel()

	for _, closed := range []bool{true, false} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
		if closed {
			require.NoError(t, l.Close())
		} else {
			go func() {
				if c, err := l.Accept(); err == nil {
					_ = c.Close()
				}
			}()
		}
		lines.Take("")
		require.Error(t, Detect(t.Context(), nil, &slithub_mirror_model.MirrorSSH{Host: "127.0.0.1", Port: port}, nil))
		assert.Len(t, lines.Take("dest=git host=127.0.0.1 outcome=failed"), 1, "closed=%t", closed)
		_ = l.Close()
	}
}
