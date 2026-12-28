// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package sender

import (
	"net"
	"strconv"
	"testing"

	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSendFailureLogged(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	require.NoError(t, l.Close())
	defer test.MockVariableValue(&setting.MailService, &setting.Mailer{Protocol: "smtp", SMTPAddr: "127.0.0.1", SMTPPort: port, FromEmail: "gitea@example.com"})()
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: slithub_egress.DestMailer.Key(), Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })
	lines, cancel := test.NewLogLines(log.DEFAULT)
	defer cancel()
	require.Error(t, Send(&SMTPSender{}, NewMessage("u@example.com", "subject", "body")))
	got := lines.Take("outcome=failed")
	require.Len(t, got, 1)
	assert.Contains(t, got[0], "dest=mailer host=127.0.0.1 outcome=failed")
}
