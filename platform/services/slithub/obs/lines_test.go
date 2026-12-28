// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package obs

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"

	admin_model "gitea.dev/models/admin"
	webhook_model "gitea.dev/models/webhook"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/logfmt"
	"gitea.dev/modules/structs"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lockedBuffer is a WriteCloser on a buffer that the writer goroutine and the test share.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) Close() error { return nil }

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestStreamLinesJSON: BR-ADMIN-07-002 #5 a webhook delivery, a background job, an import and an exception each
// produce a JSON entry in their log.
func TestStreamLinesJSON(t *testing.T) {
	const writerName = "x11c-test"
	add := func(logger string, mode log.WriterMode) *lockedBuffer {
		buf := &lockedBuffer{}
		w := log.NewEventWriterBase(writerName, "test", mode)
		w.FormatMessage = logfmt.Formatter(true)
		w.OutputWriteCloser = buf
		l := log.GetManager().GetLogger(logger)
		l.AddWriters(w)
		t.Cleanup(func() { _ = l.RemoveWriter(writerName) })
		return buf
	}
	bufs := map[string]*lockedBuffer{
		"webhooks":     add("slithub_webhooks", log.WriterMode{Level: log.INFO}),
		"jobs":         add("slithub_jobs", log.WriterMode{Level: log.INFO}),
		"importexport": add("slithub_importexport", log.WriterMode{Level: log.INFO}),
		"exceptions":   add(log.DEFAULT, log.WriterMode{Level: log.ERROR, Prefix: "exceptions"}),
	}

	WebhookLine(&webhook_model.Webhook{ID: 1, URL: "https://hooks.example.test/path"}, &webhook_model.HookTask{UUID: "x11c", IsSucceed: true})
	JobLine("x11c_task", "finished", time.Now())
	ImportLine(&admin_model.Task{ID: 1, Status: structs.TaskStatusFinished, DoerID: 1})
	log.Error("x11c exception line")

	for stream, buf := range bufs {
		var line string
		require.Eventually(t, func() bool {
			line = strings.TrimSpace(buf.String())
			return line != ""
		}, 5*time.Second, 20*time.Millisecond, stream)
		first := strings.SplitN(line, "\n", 2)[0]
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(first), &m), "%s: %s", stream, first)
		assert.Equal(t, stream, m["stream"], first)
	}
}
