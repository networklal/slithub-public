// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"testing"

	"gitea.dev/services/auth/source/ldap"

	"github.com/stretchr/testify/assert"
)

func TestKeepBindPassword(t *testing.T) {
	stored := func() *ldap.Source {
		// secret-scan:fixture test-only value
		return &ldap.Source{Host: "ldap-a", Port: 389, SecurityProtocol: ldap.SecurityProtocolUnencrypted, BindDN: "cn=a", BindPassword: "stored-pw"}
	}
	for _, c := range []struct {
		name   string
		edit   func(*ldap.Source)
		form   string
		keep   bool
		wantPW string
	}{
		{"host change, empty password", func(s *ldap.Source) { s.Host = "ldap-evil" }, "", false, ""},
		{"port change, empty password", func(s *ldap.Source) { s.Port = 636 }, "", false, ""},
		{"protocol change, empty password", func(s *ldap.Source) { s.SecurityProtocol = ldap.SecurityProtocolLDAPS }, "", false, ""},
		{"bind DN change, empty password", func(s *ldap.Source) { s.BindDN = "cn=b" }, "", false, ""},
		{"same fields: the stored password is kept", func(s *ldap.Source) { s.Filter = "(uid=%s)" }, "", true, "stored-pw"},
		// secret-scan:fixture test-only value
		{"new password: used", func(s *ldap.Source) { s.Host = "ldap-b"; s.BindPassword = "new-pw" }, "new-pw", true, "new-pw"},
		{"BR-IAM-02-011 #7 turning SkipVerify on asks for the stored bind password again", func(s *ldap.Source) { s.SkipVerify = true }, "", false, ""},
	} {
		next := stored()
		next.BindPassword = ""
		c.edit(next)
		got, keep := KeepBindPassword(next, stored(), c.form)
		assert.Equal(t, c.keep, keep, c.name)
		if keep {
			assert.Equal(t, c.wantPW, got.(*ldap.Source).BindPassword, c.name)
		}
	}
	// SkipVerify true to false makes the connection stricter: the stored password is kept (X11-21)
	prev := stored()
	prev.SkipVerify = true
	next := stored()
	next.BindPassword = ""
	got, keep := KeepBindPassword(next, prev, "")
	assert.True(t, keep, "SkipVerify off keeps the stored password")
	assert.Equal(t, "stored-pw", got.(*ldap.Source).BindPassword, "SkipVerify off keeps the stored password")
	// a source without a stored bind password saves a connection change without one (X11-21)
	for _, c := range []struct {
		name string
		edit func(*ldap.Source)
	}{
		{"BR-IAM-02-011 #6 an LDAP source without a stored bind password changes host without typing one", func(s *ldap.Source) { s.Host = "ldap-b" }},
		{"BR-IAM-02-033 #6 a DLDAP source without a stored password changes port and saves", func(s *ldap.Source) { s.Port = 636 }},
	} {
		prev := stored()
		prev.BindPassword = ""
		next := stored()
		next.BindPassword = ""
		c.edit(next)
		got, keep := KeepBindPassword(next, prev, "")
		assert.True(t, keep, c.name)
		assert.Empty(t, got.(*ldap.Source).BindPassword, c.name)
	}
}
