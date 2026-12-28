// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package smtpin

import "time"

// Robustness limits of the listener (contract S51 D9, A-50): no BRD row and no operator sets them.
const (
	maxRcptPerMessage    = 50   // accepted RCPT commands of one message
	maxCommandLine       = 512  // octets with CRLF, RFC 5321 4.5.3.1.4
	maxDataLine          = 1000 // octets with CRLF, RFC 5321 4.5.3.1.6
	maxSessions          = 32   // concurrent sessions
	maxSessionsPerSource = 4    // concurrent sessions of one remote address, IPv6 by /64
	maxCommands          = 500  // command lines of one session; 9 messages of 50 recipients fit

	// maxMessageSizeWhenUnlimited replaces MAXIMUM_MESSAGE_SIZE = 0, so a message in memory stays bounded.
	maxMessageSizeWhenUnlimited = 10485760

	acceptRetryDelay = time.Second // pause after a failed Accept, so the loop cannot spin
)

// Timeouts. Variables only so that the tests can shorten them.
var (
	commandTimeout  = 60 * time.Second  // per read and write
	dataTimeout     = 120 * time.Second // per DATA line read
	sessionDeadline = 10 * time.Minute  // absolute: a client that drips bytes is closed
)
