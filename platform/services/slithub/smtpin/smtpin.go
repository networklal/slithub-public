// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package smtpin is the inbound SMTP listener for replies to notification mails (contract S51).
// It receives only: no AUTH, no relay, no queue.
package smtpin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"gitea.dev/modules/log"
	"gitea.dev/modules/process"
)

// Config holds the values of the listener; the caller reads them from the settings.
type Config struct {
	Port              int
	Domain            string // named in the greeting
	CertFile, KeyFile string // read at each handshake
	MaxMessageSize    int64
	TokenOf           func(addr string) string // the reply token of an address, "" when it is not the reply address
	RequireTLS        func() bool              // read at each MAIL, RCPT and DATA
}

// Deliver takes one accepted message with all its accepted recipients. An error answers 451.
type Deliver func(ctx context.Context, rcpts []string, r io.Reader) error

// Start listens on the port and serves in the background until ctx ends.
func Start(ctx context.Context, cfg Config, deliver func(ctx context.Context, rcpts []string, r io.Reader) error) error {
	l, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.Port))
	if err != nil {
		return fmt.Errorf("inbound SMTP listener: %w", err)
	}
	ctx, _, finished := process.GetManager().AddTypedContext(ctx, "Inbound SMTP", process.SystemProcessType, true)
	log.Info("Inbound SMTP: listening on %s", l.Addr().String())
	go func() {
		defer finished()
		serve(ctx, l, cfg, deliver)
	}()
	return nil
}

// serve accepts connections until ctx ends, and returns after the last session ended.
func serve(ctx context.Context, l net.Listener, cfg Config, deliver Deliver) {
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		total    int
		bySource = map[string]int{}
	)
	defer wg.Wait()

	failing := false // one line for a run of failed accepts
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if !failing {
				failing = true
				log.Error("Inbound SMTP: accept failed")
			}
			time.Sleep(acceptRetryDelay)
			continue
		}
		failing = false
		source, _, err := net.SplitHostPort(conn.RemoteAddr().String())
		if err != nil {
			source = conn.RemoteAddr().String()
		}

		key := sourceKey(source)
		mu.Lock()
		full := total >= maxSessions || bySource[key] >= maxSessionsPerSource
		if !full {
			total++
			bySource[key]++
		}
		mu.Unlock()
		if full {
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			_, _ = io.WriteString(conn, "421 4.3.2 Too many connections\r\n")
			_ = conn.Close()
			log.Info("Inbound SMTP: session %s closed with %d", source, 421)
			continue
		}

		wg.Go(func() {
			defer func() {
				mu.Lock()
				total--
				if bySource[key]--; bySource[key] <= 0 {
					delete(bySource, key)
				}
				mu.Unlock()
			}()
			runSession(ctx, conn, source, cfg, deliver)
		})
	}
}

// sourceKey is what the sessions of one source are counted by: an IPv6 address by its /64 prefix.
func sourceKey(host string) string {
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return host
	}
	prefix, err := addr.Prefix(64)
	if err != nil {
		return host
	}
	return prefix.String()
}
