// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package sshkey holds the bundled list of publicly known compromised SSH keys and its check (contract S25,
// BR-IAM-05-042). The list is embedded data, never fetched; no setting turns the check off.
package sshkey

import (
	_ "embed"
	"errors"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

// ErrCompromised is the refusal of a key on the list.
var ErrCompromised = errors.New("the key is known to be compromised: it is on the list of publicly known compromised keys and cannot be used")

//go:embed compromised.txt
var compromisedList string

var (
	listOnce sync.Once
	list     map[string]string // fingerprint -> source-id
)

// parseList reads lines "SHA256:<fingerprint> <source-id>"; "#" starts a comment.
func parseList(data string) map[string]string {
	m := map[string]string{}
	for line := range strings.SplitSeq(data, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 2 {
			m[fields[0]] = fields[1]
		}
	}
	return m
}

func compromisedSet() map[string]string {
	listOnce.Do(func() { list = parseList(compromisedList) })
	return list
}

// Compromised reports whether the key line is on the list; a line that does not parse is not (upstream reports it).
// For an OpenSSH certificate the certificate, its key and its signature key are checked (A-131 D-87).
func Compromised(content string) bool {
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(content))
	if err != nil {
		return false
	}
	keys := []ssh.PublicKey{pk}
	if cert, ok := pk.(*ssh.Certificate); ok {
		keys = append(keys, cert.Key, cert.SignatureKey)
	}
	set := compromisedSet()
	for _, k := range keys {
		if k == nil {
			continue
		}
		if _, ok := set[ssh.FingerprintSHA256(k)]; ok {
			return true
		}
	}
	return false
}

// CheckCompromised returns ErrCompromised for a key on the list, otherwise nil.
func CheckCompromised(content string) error {
	if Compromised(content) {
		return ErrCompromised
	}
	return nil
}
