// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldap // slithub: BR-IAM-02-006

import (
	"crypto/tls"

	"gitea.dev/services/slithub/ldapdn"
)

// Wiring of contract S45b: Go forces this package (the fields of Source, the unexported dial); the logic is in
// services/slithub/ldapdn.

// SlithubTLSOptions are the TLS settings of the source.
func (source *Source) SlithubTLSOptions() ldapdn.TLSOptions {
	return ldapdn.TLSOptions{
		CAFile:     source.SlithubTLSCAFile,
		MinVersion: source.SlithubTLSMinVersion,
		MaxVersion: source.SlithubTLSMaxVersion,
		Ciphers:    source.SlithubTLSCiphers,
		CertFile:   source.SlithubTLSCertFile,
		KeyFile:    source.SlithubTLSKeyFile,
	}
}

// slithubTLSConfig builds the one config that dial hands to LDAPS and StartTLS; a variable so that a test can swap it (P16).
var slithubTLSConfig = func(source *Source) (*tls.Config, error) {
	return ldapdn.TLSConfig(source.Host, source.SkipVerify, source.SlithubTLSOptions())
}
