// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package sigdetail holds the key details a signature badge shows (BR-REPO-06-021, contract W18-REPO06b D7).
package sigdetail

// Details of a commit or tag signature; an empty value is unknown.
type Details struct {
	Type        string // TypeGPG, TypeSSH or TypeX509
	Fingerprint string
	Signer      string
}

const (
	TypeGPG  = "GPG"
	TypeSSH  = "SSH"
	TypeX509 = "X.509"
)
