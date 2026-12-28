// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package smtpin

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"gitea.dev/modules/log"
)

const (
	readBufferSize = 4096         // above maxDataLine, so a full buffer means the line is too long
	redacted       = "[redacted]" // stands for an address in the log
)

// errClose ends a session; the reply, if any, is already written.
var errClose = errors.New("session closed")

type session struct {
	ctx     context.Context
	cfg     Config
	deliver Deliver
	source  string
	raw     net.Conn // the accepted connection
	conn    net.Conn // raw, or the TLS connection on it
	br      *bufio.Reader
	end     time.Time // the session deadline
	code    int       // the last reply code, for the log

	tls      bool
	greeted  bool // EHLO or HELO seen
	mail     bool // inside a transaction
	rcpts    []string
	commands int // of the whole session: STARTTLS and RSET do not reset it
}

// runSession serves one connection and closes it.
func runSession(ctx context.Context, conn net.Conn, source string, cfg Config, deliver Deliver) {
	s := &session{ctx: ctx, cfg: cfg, deliver: deliver, source: source, raw: conn, end: time.Now().Add(sessionDeadline)}
	s.use(conn)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer func() {
		// the peer is not trusted: a panic while reading its bytes ends its session, not the process.
		// The panic value is dropped: it can quote the message or the reply address.
		if recover() != nil {
			log.Error("Inbound SMTP: session failed")
		}
		stop()
		_ = s.conn.Close()
		log.Info("Inbound SMTP: session %s closed with %d", s.source, s.code)
	}()

	if err := s.reply(220, s.cfg.Domain+" ESMTP slithub"); err != nil {
		return
	}
	for {
		line, err := s.readLine(maxCommandLine, commandTimeout)
		if err != nil {
			return
		}
		if !bytes.HasSuffix(line, []byte("\r\n")) {
			_ = s.reply(500, "5.5.2 Bare LF not allowed")
			return
		}
		if s.commands++; s.commands > maxCommands {
			_ = s.reply(421, "4.7.0 Too many commands")
			return
		}
		if err := s.command(string(line[:len(line)-2])); err != nil {
			return
		}
	}
}

func (s *session) use(conn net.Conn) {
	s.conn = conn
	s.br = bufio.NewReaderSize(conn, readBufferSize)
}

// deadline is now plus d, never after the session deadline.
func (s *session) deadline(d time.Duration) time.Time {
	t := time.Now().Add(d)
	if t.After(s.end) {
		return s.end
	}
	return t
}

// readLine returns one line with its LF. It answers and fails on a line over limit and after the session deadline.
func (s *session) readLine(limit int, timeout time.Duration) ([]byte, error) {
	if !time.Now().Before(s.end) {
		return nil, s.expired()
	}
	_ = s.conn.SetReadDeadline(s.deadline(timeout))
	line, err := s.br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) || len(line) > limit {
		_ = s.reply(500, "5.5.2 Line too long")
		return nil, errClose
	}
	if err != nil {
		if !time.Now().Before(s.end) {
			return nil, s.expired()
		}
		return nil, err
	}
	return line, nil
}

func (s *session) expired() error {
	s.code = 421
	_ = s.conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = io.WriteString(s.conn, "421 4.4.2 Session time limit\r\n")
	return errClose
}

// reply writes one reply; more lines of the same code make a multiline reply.
func (s *session) reply(code int, lines ...string) error {
	s.code = code
	var b strings.Builder
	for i, line := range lines {
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		b.WriteString(strconv.Itoa(code) + sep + line + "\r\n")
	}
	_ = s.conn.SetWriteDeadline(s.deadline(commandTimeout))
	_, err := io.WriteString(s.conn, b.String())
	return err
}

func (s *session) reset() {
	s.mail, s.rcpts = false, nil
}

func (s *session) command(line string) error {
	verb, arg, _ := strings.Cut(line, " ")
	verb = strings.ToUpper(verb)
	// the TLS rule comes before the order of the commands (D7)
	if (verb == "MAIL" || verb == "RCPT" || verb == "DATA") && !s.tls && s.cfg.RequireTLS() {
		return s.reply(530, "5.7.0 Must issue a STARTTLS command first")
	}
	switch verb {
	case "EHLO", "HELO":
		return s.hello(verb)
	case "STARTTLS":
		return s.startTLS(arg)
	case "MAIL":
		return s.mailFrom(arg)
	case "RCPT":
		return s.rcptTo(arg)
	case "DATA":
		return s.data(arg)
	case "RSET":
		s.reset()
		return s.reply(250, "2.0.0 Ok")
	case "NOOP":
		return s.reply(250, "2.0.0 Ok")
	case "QUIT":
		_ = s.reply(221, "2.0.0 Bye")
		return errClose
	}
	return s.reply(502, "5.5.1 Command not implemented")
}

func (s *session) badSequence() error {
	return s.reply(503, "5.5.1 Bad sequence of commands")
}

func (s *session) badSyntax() error {
	return s.reply(501, "5.5.4 Syntax error in parameters")
}

func (s *session) certificate() (*tls.Certificate, error) {
	c, err := tls.LoadX509KeyPair(s.cfg.CertFile, s.cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *session) maxSize() int64 {
	if s.cfg.MaxMessageSize > 0 {
		return s.cfg.MaxMessageSize
	}
	return maxMessageSizeWhenUnlimited
}

func (s *session) hello(verb string) error {
	s.greeted = true
	s.reset()
	if verb == "HELO" {
		return s.reply(250, s.cfg.Domain)
	}
	lines := []string{s.cfg.Domain}
	if s.cfg.MaxMessageSize > 0 {
		lines = append(lines, "SIZE "+strconv.FormatInt(s.cfg.MaxMessageSize, 10))
	}
	lines = append(lines, "8BITMIME")
	if !s.tls {
		if _, err := s.certificate(); err == nil {
			lines = append(lines, "STARTTLS")
		}
	}
	return s.reply(250, lines...)
}

func (s *session) startTLS(arg string) error {
	if s.tls || !s.greeted { // D9: EHLO or HELO comes first
		return s.badSequence()
	}
	if arg != "" {
		return s.badSyntax()
	}
	if _, err := s.certificate(); err != nil {
		return s.reply(454, "4.7.0 TLS not available")
	}
	if err := s.reply(220, "2.0.0 Ready to start TLS"); err != nil {
		return err
	}
	// plaintext sent behind STARTTLS must not be read as if it came over TLS (CVE-2011-0411 class)
	if s.br.Buffered() > 0 {
		return errClose
	}
	conn := tls.Server(s.conn, &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.certificate() },
	})
	_ = s.conn.SetDeadline(s.deadline(commandTimeout))
	if err := conn.HandshakeContext(s.ctx); err != nil {
		log.Info("Inbound SMTP: TLS handshake with %s failed", s.source)
		return errClose
	}
	s.use(conn)
	s.tls, s.greeted = true, false
	s.reset()
	return nil
}

// path reads "FROM:<a@b> params" or "TO:<a@b> params".
func path(arg, prefix string) (address string, params []string, ok bool) {
	if len(arg) < len(prefix) || !strings.EqualFold(arg[:len(prefix)], prefix) {
		return "", nil, false
	}
	rest := strings.TrimLeft(arg[len(prefix):], " ")
	if !strings.HasPrefix(rest, "<") {
		return "", nil, false
	}
	address, after, found := strings.Cut(rest[1:], ">")
	if !found {
		return "", nil, false
	}
	return address, strings.Fields(after), true
}

func (s *session) mailFrom(arg string) error {
	if !s.greeted || s.mail {
		return s.badSequence()
	}
	_, params, ok := path(arg, "FROM:")
	if !ok {
		return s.badSyntax()
	}
	for _, p := range params {
		name, value, _ := strings.Cut(p, "=")
		if !strings.EqualFold(name, "SIZE") {
			continue
		}
		size, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			return s.badSyntax()
		}
		if size > uint64(s.maxSize()) {
			return s.reply(552, "5.3.4 Message too big")
		}
	}
	s.mail = true
	return s.reply(250, "2.1.0 Ok")
}

func (s *session) rcptTo(arg string) error {
	if !s.mail {
		return s.badSequence()
	}
	to, _, ok := path(arg, "TO:")
	if !ok {
		return s.badSyntax()
	}
	if slices.ContainsFunc(s.rcpts, func(r string) bool { return strings.EqualFold(r, to) }) {
		return s.reply(250, "2.1.5 Ok")
	}
	if len(s.rcpts) >= maxRcptPerMessage {
		return s.reply(452, "4.5.3 Too many recipients")
	}
	// only the reply address of the instance: no relay
	if s.cfg.TokenOf(to) == "" {
		return s.reply(550, "5.1.1 Mailbox unavailable")
	}
	s.rcpts = append(s.rcpts, to)
	return s.reply(250, "2.1.5 Ok")
}

func (s *session) data(arg string) error {
	if len(s.rcpts) == 0 {
		return s.badSequence()
	}
	if arg != "" {
		return s.badSyntax()
	}
	if err := s.reply(354, "End data with <CR><LF>.<CR><LF>"); err != nil {
		return err
	}
	msg, size, err := s.readData()
	if err != nil {
		return err
	}
	rcpts := s.rcpts
	s.reset()
	if size > s.maxSize() {
		return s.answer(552, "5.3.4 Message too big", size)
	}
	// the addresses stay out: the recipient is a signed reply token, the sender is what the client typed
	log.Debug("Inbound SMTP: envelope from %s to %s", redacted, redacted)
	// one call for all recipients, so the message is parsed and handled once
	if err := s.deliver(s.ctx, rcpts, bytes.NewReader(msg)); err != nil {
		return s.answer(451, "4.3.0 Message not processed", size)
	}
	return s.answer(250, "2.0.0 Ok", size)
}

func (s *session) answer(code int, text string, size int64) error {
	log.Info("Inbound SMTP: message from %s answered %d, %d octets", s.source, code, size)
	return s.reply(code, text)
}

// readData reads up to CRLF "." CRLF; a bare LF never ends the data (SMTP smuggling). size counts every
// octet of the message; above the limit the message is dropped and the rest is only counted.
func (s *session) readData() (msg []byte, size int64, err error) {
	var buf bytes.Buffer
	limit := s.maxSize()
	afterCRLF := true // the DATA command line ended in CRLF
	for {
		line, err := s.readLine(maxDataLine, dataTimeout)
		if err != nil {
			return nil, 0, err
		}
		if afterCRLF && string(line) == ".\r\n" {
			return buf.Bytes(), size, nil
		}
		if afterCRLF && line[0] == '.' {
			line = line[1:] // dot unstuffing
		}
		afterCRLF = bytes.HasSuffix(line, []byte("\r\n"))
		size += int64(len(line))
		if size > limit {
			buf = bytes.Buffer{}
			continue
		}
		buf.Write(line)
	}
}
