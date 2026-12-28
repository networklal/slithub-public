// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd // slithub: BR-IAM-02-006

import (
	"gitea.dev/services/auth/source/ldap"
	"gitea.dev/services/slithub/ldapdn"

	"github.com/urfave/cli/v3"
)

// slithubLdapTLS applies the TLS flags of add-ldap and update-ldap when set (an empty value clears a setting) and
// checks the result (contract S45b D6).
func slithubLdapTLS(c *cli.Command, config *ldap.Source) error {
	for flag, field := range map[string]*string{
		"tls-ca-file":          &config.SlithubTLSCAFile,
		"tls-min-version":      &config.SlithubTLSMinVersion,
		"tls-max-version":      &config.SlithubTLSMaxVersion,
		"tls-ciphers":          &config.SlithubTLSCiphers,
		"tls-client-cert-file": &config.SlithubTLSCertFile,
		"tls-client-key-file":  &config.SlithubTLSKeyFile,
	} {
		if c.IsSet(flag) {
			*field = c.String(flag)
		}
	}
	return ldapdn.CheckTLS(config.SlithubTLSOptions())
}
