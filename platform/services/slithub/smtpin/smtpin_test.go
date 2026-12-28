// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package smtpin

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gitea.dev/modules/log"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type client struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

// reply reads one reply, all its lines.
func (c *client) reply() string {
	c.t.Helper()
	var all strings.Builder
	for {
		line, err := c.r.ReadString('\n')
		require.NoError(c.t, err)
		all.WriteString(line)
		if len(line) < 4 || line[3] == ' ' {
			return all.String()
		}
	}
}

func (c *client) write(s string) {
	c.t.Helper()
	_, err := io.WriteString(c.conn, s)
	require.NoError(c.t, err)
}

func (c *client) expect(command, prefix string) string {
	c.t.Helper()
	c.write(command + "\r\n")
	got := c.reply()
	assert.True(c.t, strings.HasPrefix(got, prefix), "%.40s: want %q, got %q", command, prefix, got)
	return got
}

func (c *client) closed() {
	c.t.Helper()
	_, err := c.r.ReadString('\n')
	assert.Error(c.t, err)
}

func (c *client) startTLS() {
	c.t.Helper()
	c.expect("STARTTLS", "220 2.0.0 ")
	conn := tls.Client(c.conn, &tls.Config{InsecureSkipVerify: true}) // the certificate is made by the test
	require.NoError(c.t, conn.Handshake())
	c.conn, c.r = conn, bufio.NewReader(conn)
}

func writeCert(t *testing.T, certFile, keyFile string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))
}

func testConfig(t *testing.T, required bool) Config {
	dir := t.TempDir()
	cfg := Config{
		Domain: "example.com", CertFile: filepath.Join(dir, "cert.pem"), KeyFile: filepath.Join(dir, "key.pem"), MaxMessageSize: 3000,
		TokenOf: func(addr string) string {
			rest, ok := strings.CutPrefix(addr, "incoming+")
			if !ok {
				return ""
			}
			token, ok := strings.CutSuffix(rest, "@example.com")
			if !ok {
				return ""
			}
			return token
		},
		RequireTLS: func() bool { return required },
	}
	writeCert(t, cfg.CertFile, cfg.KeyFile)
	return cfg
}

type delivered struct {
	rcpts []string
	msg   string
}

// start serves on a loopback port and returns its address and the channel of delivered messages.
func start(t *testing.T, cfg Config) (string, chan delivered) {
	got := make(chan delivered, 100)
	return startWith(t, cfg, func(_ context.Context, rcpts []string, r io.Reader) error {
		b, err := io.ReadAll(r)
		got <- delivered{rcpts, string(b)}
		return err
	}), got
}

func startWith(t *testing.T, cfg Config, deliver Deliver) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		serve(ctx, l, cfg, deliver)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return l.Addr().String()
}

func dialFrom(t *testing.T, addr, source string) *client {
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
	conn, err := d.Dial("tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	return &client{t: t, conn: conn, r: bufio.NewReader(conn)}
}

// dial connects and reads the greeting.
func dial(t *testing.T, addr string) *client {
	c := dialFrom(t, addr, "127.0.0.1")
	assert.Equal(t, "220 example.com ESMTP slithub\r\n", c.reply())
	return c
}

func (c *client) envelope(rcpt string) {
	c.t.Helper()
	c.expect("MAIL FROM:<a@example.com>", "250 2.1.0 ")
	c.expect("RCPT TO:<"+rcpt+">", "250 2.1.5 ")
}

const rcptX = "incoming+x@example.com"

func TestRefusesMailBeforeStartTLS(t *testing.T) {
	addr, got := start(t, testConfig(t, true))
	c := dial(t, addr)
	c.expect("RCPT TO:<"+rcptX+">", "530 5.7.0 ")
	assert.Contains(t, c.expect("EHLO t", "250-example.com\r\n"), "250 STARTTLS\r\n")
	c.expect("MAIL FROM:<a@example.com>", "530 5.7.0 Must issue a STARTTLS command first")
	c.expect("DATA", "530 5.7.0 ")
	assert.Empty(t, got)
}

func TestStartTLSThenMail(t *testing.T) {
	addr, got := start(t, testConfig(t, true))
	c := dial(t, addr)
	c.expect("EHLO t", "250")
	c.startTLS()
	c.expect("MAIL FROM:<a@example.com>", "503 ") // EHLO is required again
	assert.NotContains(t, c.expect("EHLO t", "250"), "STARTTLS")
	c.expect("STARTTLS", "503 ")
	c.envelope(rcptX)
	c.expect("DATA", "354 ")
	c.expect("Subject: s\r\n\r\n..dot\r\nhello\r\n.", "250 2.0.0 Ok")
	d := <-got
	assert.Equal(t, []string{rcptX}, d.rcpts)
	assert.Equal(t, "Subject: s\r\n\r\n.dot\r\nhello\r\n", d.msg)
	c.expect("QUIT", "221 2.0.0 Bye")
	c.closed()
}

func TestPlainAllowedWhenNotRequired(t *testing.T) {
	addr, _ := start(t, testConfig(t, false))
	c := dial(t, addr)
	c.expect("HELO t", "250 example.com")
	c.envelope(rcptX)
	c.expect("RSET", "250 2.0.0 ")
	c.expect("NOOP", "250 2.0.0 ")
	c.expect("VRFY a", "502 5.5.1 ")
}

func TestRcptOnlyReplyAddress(t *testing.T) {
	addr, got := start(t, testConfig(t, false))
	c := dial(t, addr)
	c.expect("EHLO t", "250")
	c.expect("MAIL FROM:<a@example.com>", "250")
	c.expect("RCPT TO:<someone@example.org>", "550 5.1.1 Mailbox unavailable")
	c.expect("DATA", "503 ")
	c.expect("RCPT TO:<"+rcptX+">", "250")
	c.expect("RCPT TO:<"+rcptX+">", "250")
	c.expect("DATA", "354 ")
	c.expect("hi\r\n.", "250")
	assert.Len(t, got, 1)
}

func TestMaxMessageSize(t *testing.T) {
	addr, got := start(t, testConfig(t, false))
	c := dial(t, addr)
	assert.Contains(t, c.expect("EHLO t", "250"), "SIZE 3000\r\n")
	c.expect("MAIL FROM:<a@example.com> SIZE=3001", "552 5.3.4 ")
	c.envelope(rcptX)
	c.expect("DATA", "354 ")
	c.expect(strings.Repeat(strings.Repeat("a", 998)+"\r\n", 4)+".", "552 5.3.4 Message too big")
	assert.Empty(t, got)
	c.envelope(rcptX) // the session goes on
}

func TestCommandTimeout(t *testing.T) {
	t.Cleanup(test.MockVariableValue(&commandTimeout, 200*time.Millisecond))
	addr, _ := start(t, testConfig(t, true))
	dial(t, addr).closed()
}

func TestSessionDeadline(t *testing.T) {
	t.Cleanup(test.MockVariableValue(&sessionDeadline, 500*time.Millisecond))
	addr, _ := start(t, testConfig(t, true))
	c := dial(t, addr)
	c.write("NO") // a line that never ends
	assert.Equal(t, "421 4.4.2 Session time limit\r\n", c.reply())
	c.closed()
}

func TestCertificateReadPerHandshake(t *testing.T) {
	cfg := testConfig(t, true)
	require.NoError(t, os.Remove(cfg.CertFile))
	addr, _ := start(t, cfg)
	writeCert(t, cfg.CertFile, cfg.KeyFile) // written after the start
	c := dial(t, addr)
	c.expect("EHLO t", "250")
	c.startTLS()
}

func TestNoStartTLSWithoutCertificate(t *testing.T) {
	cfg := testConfig(t, true)
	cfg.CertFile = ""
	addr, _ := start(t, cfg)
	c := dial(t, addr)
	assert.NotContains(t, c.expect("EHLO t", "250"), "STARTTLS")
	c.expect("STARTTLS", "454 4.7.0 TLS not available")
	c.expect("MAIL FROM:<a@example.com>", "530 ")
}

func TestLineTooLongRefused(t *testing.T) {
	addr, got := start(t, testConfig(t, false))
	c := dial(t, addr)
	c.expect("NOOP "+strings.Repeat("a", maxCommandLine-7), "250") // exactly 512 octets
	c.expect("NOOP "+strings.Repeat("a", maxCommandLine-6), "500 5.5.2 Line too long")
	c.closed()

	c = dial(t, addr)
	c.expect("EHLO t", "250")
	c.envelope(rcptX)
	c.expect("DATA", "354 ")
	c.expect(strings.Repeat("a", maxDataLine-1), "500 5.5.2 Line too long")
	c.closed()
	assert.Empty(t, got)
}

func TestStartTLSDiscardsPipelinedPlaintext(t *testing.T) {
	addr, got := start(t, testConfig(t, true))
	c := dial(t, addr)
	c.expect("EHLO t", "250")
	c.write("STARTTLS\r\nMAIL FROM:<a@example.com>\r\n")
	assert.True(t, strings.HasPrefix(c.reply(), "220 "))
	c.closed()
	assert.Empty(t, got)
}

func TestCommandOrder(t *testing.T) {
	addr, _ := start(t, testConfig(t, false))
	c := dial(t, addr)
	c.expect("MAIL FROM:<a@example.com>", "503 ")
	c.expect("EHLO t", "250")
	c.expect("RCPT TO:<"+rcptX+">", "503 ")
	c.expect("DATA", "503 ")
	c.expect("MAIL FROM:<a@example.com>", "250")
	c.expect("MAIL FROM:<a@example.com>", "503 ")
	for i := range maxRcptPerMessage {
		c.expect("RCPT TO:<incoming+"+strconv.Itoa(i)+"@example.com>", "250")
	}
	c.expect("RCPT TO:<"+rcptX+">", "452 4.5.3 Too many recipients")
}

func TestConnectionLimit(t *testing.T) {
	addr, _ := start(t, testConfig(t, true))
	for i := range maxSessions / maxSessionsPerSource { // Linux answers on all of 127.0.0.0/8
		source := "127.0.0." + strconv.Itoa(i+1)
		for range maxSessionsPerSource {
			assert.True(t, strings.HasPrefix(dialFrom(t, addr, source).reply(), "220 "))
		}
		if i == 0 {
			assert.Equal(t, "421 4.3.2 Too many connections\r\n", dialFrom(t, addr, source).reply())
		}
	}
	assert.Equal(t, "421 4.3.2 Too many connections\r\n", dialFrom(t, addr, "127.0.0.200").reply())
}

func TestBareLFRefused(t *testing.T) {
	addr, got := start(t, testConfig(t, false))
	c := dial(t, addr)
	c.write("EHLO t\n")
	assert.True(t, strings.HasPrefix(c.reply(), "500 5.5.2 Bare LF not allowed"))
	c.closed()

	c = dial(t, addr)
	c.expect("EHLO t", "250")
	c.envelope(rcptX)
	c.expect("DATA", "354 ")
	// neither "LF . LF" nor "LF . CRLF" ends the data: the second message is text, not commands
	c.expect("one\n.\nMAIL FROM:<b@example.com>\r\ntwo\n.\r\nthree\r\n.", "250")
	assert.Contains(t, (<-got).msg, "three\r\n")
	c.expect("QUIT", "221")
}

func TestHeaderTokenMustMatchRcpt(t *testing.T) {
	// the comparison is made by the delivery function; the listener passes the accepted address and answers 250
	addr, got := start(t, testConfig(t, false))
	c := dial(t, addr)
	c.expect("EHLO t", "250")
	c.envelope(rcptX)
	c.expect("DATA", "354 ")
	c.expect("To: incoming+other@example.com\r\n\r\nhi\r\n.", "250")
	assert.Equal(t, []string{rcptX}, (<-got).rcpts)
}

func TestNoEnvelopeAddressInInfoLog(t *testing.T) {
	lc, cleanup := test.NewLogChecker(log.DEFAULT)
	defer cleanup()
	lc.Mode.Level = log.INFO
	lc.Filter("secretsender", "secretreply").StopMark("closed with 221")

	addr, _ := start(t, testConfig(t, false))
	c := dial(t, addr)
	c.expect("EHLO t", "250")
	c.expect("MAIL FROM:<secretsender@example.com>", "250")
	c.expect("RCPT TO:<incoming+secretreply@example.com>", "250")
	c.expect("DATA", "354 ")
	c.expect("hi\r\n.", "250")
	c.expect("QUIT", "221")

	found, stopped := lc.Check(5 * time.Second)
	assert.True(t, stopped)
	assert.Equal(t, []bool{false, false}, found)
}

func TestStartTLSBeforeEHLORefused(t *testing.T) {
	addr, _ := start(t, testConfig(t, true))
	c := dial(t, addr)
	c.expect("STARTTLS", "503 5.5.1 ")
}

// checkAllLevels watches every level of the default logger. The returned function fails when one of the
// markers was logged; it names the marker by its position and never prints it.
func checkAllLevels(t *testing.T, seen []string, markers ...string) func() {
	lc, cleanup := test.NewLogChecker(log.DEFAULT)
	t.Cleanup(cleanup)
	lc.Mode.Level = log.TRACE
	_, resync := test.NewLogChecker(log.DEFAULT) // adding a writer makes the logger take the new level
	t.Cleanup(resync)
	lc.Filter(append(append([]string{}, seen...), markers...)...).StopMark("s51 end of check")
	return func() {
		t.Helper()
		log.Info("s51 end of check")
		found, stopped := lc.Check(5 * time.Second)
		assert.True(t, stopped)
		for i, ok := range found {
			if i < len(seen) {
				assert.True(t, ok, "expected log line %d is missing", i)
			} else {
				assert.False(t, ok, "marker %d was logged", i-len(seen))
			}
		}
	}
}

// send writes one line and checks the reply code without echoing the line in a failure.
func (c *client) send(line, code string) {
	c.t.Helper()
	c.write(line + "\r\n")
	assert.True(c.t, strings.HasPrefix(c.reply(), code), "want reply %s", code)
}

func TestNoEnvelopeDataInAnyLog(t *testing.T) {
	check := checkAllLevels(t,
		[]string{"envelope from [redacted] to [redacted]", "answered 451"},
		"s51sender", "s51token", "s51command", "s51subject", "s51body", "s51error")

	addr := startWith(t, testConfig(t, false), func(context.Context, []string, io.Reader) error {
		return errors.New("s51error")
	})
	c := dial(t, addr)
	c.send("EHLO t", "250")
	c.send("s51command s51command", "502")
	c.send("MAIL FROM:<s51sender@example.com>", "250")
	c.send("RCPT TO:<incoming+s51token@example.com>", "250")
	c.send("DATA", "354")
	c.send("Subject: s51subject\r\n\r\ns51body\r\n.", "451")
	c.send("QUIT", "221")

	check()
}

func TestPanicIsContainedAndNotLogged(t *testing.T) {
	check := checkAllLevels(t, []string{"closed with 354", "session failed"}, "s51token", "s51panic")
	addr := startWith(t, testConfig(t, false), func(context.Context, []string, io.Reader) error {
		panic("s51panic")
	})
	for range maxSessionsPerSource {
		c := dial(t, addr)
		c.send("EHLO t", "250")
		c.send("MAIL FROM:<a@example.com>", "250")
		c.send("RCPT TO:<incoming+s51token@example.com>", "250")
		c.send("DATA", "354")
		c.write("hi\r\n.\r\n")
		c.closed()
	}
	// the process lives and the slots of the ended sessions are free again
	assert.Eventually(t, func() bool {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			return false
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		line, err := bufio.NewReader(conn).ReadString('\n')
		return err == nil && strings.HasPrefix(line, "220 ")
	}, 5*time.Second, 50*time.Millisecond)

	check()
}

// scriptedListener answers Accept from a list; a nil entry is a connection whose peer is gone.
type scriptedListener struct {
	net.Listener
	results []error
}

func (l *scriptedListener) Accept() (net.Conn, error) {
	err := l.results[0]
	l.results = l.results[1:]
	if err != nil {
		return nil, err
	}
	conn, peer := net.Pipe()
	_ = peer.Close()
	return conn, nil
}

func (l *scriptedListener) Close() error { return nil }

// acceptLines counts the accept failure lines; log.LogChecker only tells whether a line was seen.
type acceptLines struct {
	*log.EventWriterBaseImpl
	count atomic.Int32
	done  chan struct{}
}

func (w *acceptLines) Run(context.Context) {
	for event := range w.Queue {
		switch msg := event.Origin.MsgSimpleText; {
		case strings.Contains(msg, "accept failed"):
			if strings.Contains(msg, "s51accept") {
				w.count.Add(100) // the error text must not be logged
			}
			w.count.Add(1)
		case strings.Contains(msg, "s51 end of accept"):
			close(w.done)
		}
	}
}

func TestAcceptFailureLoggedOncePerRun(t *testing.T) {
	w := &acceptLines{EventWriterBaseImpl: log.NewEventWriterBase("s51-accept", "test", log.WriterMode{}), done: make(chan struct{})}
	logger := log.GetManager().GetLogger(log.DEFAULT)
	logger.AddWriters(w)
	defer func() { _ = logger.RemoveWriter("s51-accept") }()

	boom := errors.New("s51accept")
	serve(context.Background(), &scriptedListener{results: []error{boom, boom, nil, boom, boom, net.ErrClosed}}, testConfig(t, true), nil)

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	serve(cancelled, &scriptedListener{results: []error{boom}}, testConfig(t, true), nil) // no line on cancellation

	log.Info("s51 end of accept")
	select {
	case <-w.done:
	case <-time.After(5 * time.Second):
		require.Fail(t, "the end line did not arrive")
	}
	assert.Equal(t, int32(2), w.count.Load())
}

func TestStartTLSResetsTransaction(t *testing.T) {
	addr, got := start(t, testConfig(t, false))
	c := dial(t, addr)
	c.expect("EHLO t", "250")
	c.envelope(rcptX)
	c.startTLS()
	c.expect("DATA", "503 ")
	c.expect("EHLO t", "250")
	c.expect("DATA", "503 ")
	assert.Empty(t, got)
}

func TestRequireTLSTurnedOnBetweenMailAndData(t *testing.T) {
	var required atomic.Bool
	cfg := testConfig(t, false)
	cfg.RequireTLS = required.Load
	addr, got := start(t, cfg)
	c := dial(t, addr)
	c.expect("EHLO t", "250")
	c.envelope(rcptX)
	required.Store(true)
	c.expect("DATA", "530 5.7.0 ")
	assert.Empty(t, got)
}

func TestOneDeliverPerMessage(t *testing.T) {
	addr, got := start(t, testConfig(t, false))
	c := dial(t, addr)
	c.expect("EHLO t", "250")
	c.envelope(rcptX)
	c.expect("RCPT TO:<incoming+y@example.com>", "250")
	c.expect("DATA", "354 ")
	c.expect("hi\r\n.", "250")
	assert.Equal(t, []string{rcptX, "incoming+y@example.com"}, (<-got).rcpts)
	assert.Empty(t, got)
}

func TestTooManyCommands(t *testing.T) {
	addr, _ := start(t, testConfig(t, false))
	c := dial(t, addr)
	c.expect("EHLO t", "250") // 1
	c.startTLS()              // 2
	c.expect("RSET", "250")   // 3
	for range maxCommands - 3 {
		c.expect("NOOP", "250")
	}
	c.expect("NOOP", "421 4.7.0 Too many commands")
	c.closed()
}

// pipeListener hands out in-memory connections with a chosen remote address.
type pipeListener struct {
	net.Listener
	conns  chan net.Conn
	closed chan struct{}
	close  sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.close.Do(func() { close(l.closed) })
	return nil
}

type fromConn struct {
	net.Conn
	remote net.Addr
}

func (c fromConn) RemoteAddr() net.Addr { return c.remote }

func TestIPv6SessionsCountByPrefix(t *testing.T) {
	l := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	cfg := testConfig(t, true)
	go func() {
		defer close(done)
		serve(ctx, l, cfg, nil)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	open := func(source string) string {
		server, peer := net.Pipe()
		t.Cleanup(func() { _ = peer.Close() })
		require.NoError(t, peer.SetDeadline(time.Now().Add(10*time.Second)))
		l.conns <- fromConn{server, &net.TCPAddr{IP: net.ParseIP(source), Port: 1000}}
		return (&client{t: t, conn: peer, r: bufio.NewReader(peer)}).reply()
	}
	for range maxSessionsPerSource {
		assert.True(t, strings.HasPrefix(open("2001:db8::1"), "220 "))
	}
	assert.Equal(t, "421 4.3.2 Too many connections\r\n", open("2001:db8::ffff:2"))
	assert.True(t, strings.HasPrefix(open("2001:db8:0:1::1"), "220 "), "another /64")
}
