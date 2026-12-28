// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldapdn_test

import (
	"testing"

	"gitea.dev/services/slithub/ldapdn"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEscapedDNBind: a DN with a comma (in the hex and the backslash writing) or a parenthesis is a DN for the bind
// path, both comma writings parse to the same DN, and the group-member filter escapes the parentheses (contract S45 D2).
func TestEscapedDNBind(t *testing.T) {
	hex := `cn=Smith\2C Jo,ou=people,dc=slithub,dc=test`
	back := `cn=Smith\, Jo,ou=people,dc=slithub,dc=test`
	paren := `cn=Jo (Ops),ou=people,dc=slithub,dc=test`
	for _, dn := range []string{hex, back, paren} {
		assert.True(t, ldapdn.IsDN(dn), dn)
	}
	a, err := ldap.ParseDN(hex)
	require.NoError(t, err)
	b, err := ldap.ParseDN(back)
	require.NoError(t, err)
	assert.True(t, a.Equal(b))
	assert.Equal(t, "Smith, Jo", a.RDNs[0].Attributes[0].Value)
	f := ldap.EscapeFilter(paren)
	assert.Contains(t, f, `\28`)
	assert.Contains(t, f, `\29`)
}
