// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package egress

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setLogForward(on bool) {
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: DestLogForward.Key(), Value: on}})
}

// TestConnPerMessageGate drives the real conn writer: every message is checked, also on an open connection (D10).
func TestConnPerMessageGate(t *testing.T) {
	defer setLogForward(false)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	conns := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns <- c
		}
	}()
	accept := func() *bufio.Reader {
		select {
		case c := <-conns:
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			return bufio.NewReader(c)
		case <-time.After(5 * time.Second):
			t.Fatal("no connection")
			return nil
		}
	}
	w := log.NewEventWriterConn("fwd", log.WriterMode{WriterOption: log.WriterConnOption{Addr: ln.Addr().String(), Protocol: "tcp"}})
	out := w.Base().OutputWriteCloser
	defer out.Close()

	setLogForward(true)
	for _, m := range []string{"a\n", "b\n"} {
		n, err := out.Write([]byte(m))
		require.NoError(t, err)
		assert.Equal(t, len(m), n)
	}
	r1 := accept()
	for _, want := range []string{"a\n", "b\n"} {
		got, err := r1.ReadString('\n')
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}

	var lines []string
	refusalLogf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	defer func() { refusalLogf = log.FallbackErrorf }()
	lastRefusalLog.Store(0)
	setLogForward(false)
	require.ErrorIs(t, ConnAllowed("127.0.0.1:1"), ErrEgressOff)
	before := testutil.ToFloat64(RefusedTotal.WithLabelValues("logforward", "switch_off"))
	for i := range 3 {
		n, err := out.Write([]byte("secret\n"))
		require.NoError(t, err, i)
		assert.Equal(t, len("secret\n"), n)
	}
	assert.InDelta(t, before+3, testutil.ToFloat64(RefusedTotal.WithLabelValues("logforward", "switch_off")), 0)
	assert.Len(t, lines, 1)
	_, err = r1.ReadString('\n')
	assert.ErrorIs(t, err, io.EOF, "the open connection is closed on refusal and carries no refused byte")

	setLogForward(true)
	_, err = out.Write([]byte("c\n"))
	require.NoError(t, err)
	got, err := accept().ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, "c\n", got)
}

func TestRefusalCounter(t *testing.T) {
	c := RefusedTotal.WithLabelValues(string(DestWebhook), "switch_off")
	before := testutil.ToFloat64(c)
	require.Error(t, DestWebhook.Check(t.Context(), "h.example"))
	assert.InDelta(t, before+1, testutil.ToFloat64(c), 0)
	d := RefusedTotal.WithLabelValues(string(DestWebhook), "policy_denied")
	before = testutil.ToFloat64(d)
	DestWebhook.Denied("h.example")
	assert.InDelta(t, before+1, testutil.ToFloat64(d), 0)
}

// TestDropConn: switch off calls the closer once and drops the message; on, nothing is closed.
func TestDropConn(t *testing.T) {
	defer setLogForward(false)
	closed := 0
	closer := func() error { closed++; return nil }
	setLogForward(false)
	assert.True(t, DropConn("127.0.0.1:1", closer))
	assert.Equal(t, 1, closed)
	setLogForward(true)
	assert.False(t, DropConn("127.0.0.1:1", closer))
	assert.Equal(t, 1, closed)
}
