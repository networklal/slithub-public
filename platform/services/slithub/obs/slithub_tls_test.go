// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package obs

import (
	"testing"
	"time"

	webhook_model "gitea.dev/models/webhook"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/logfmt"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWebhookLineType(t *testing.T) {
	buf := &lockedBuffer{}
	writer := log.NewEventWriterBase("w19-type", "test", log.WriterMode{Level: log.INFO})
	writer.FormatMessage = logfmt.Formatter(true)
	writer.OutputWriteCloser = buf
	logger := log.GetManager().GetLogger("slithub_webhooks")
	logger.AddWriters(writer)
	t.Cleanup(func() { _ = logger.RemoveWriter("w19-type") })
	WebhookLine(&webhook_model.Webhook{ID: 1, Type: "slack", URL: "https://hooks.example.test/x"}, &webhook_model.HookTask{UUID: "w19"})
	require.Eventually(t, func() bool { return buf.String() != "" }, 5*time.Second, 20*time.Millisecond)
	assert.Contains(t, buf.String(), `"type":"slack"`)
}
