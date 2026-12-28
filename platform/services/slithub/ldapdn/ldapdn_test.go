// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldapdn_test

import (
	"errors"
	"testing"
	"time"

	"gitea.dev/services/slithub/ldapdn"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsDN(t *testing.T) {
	assert.False(t, ldapdn.IsDN("ldap-alice"))
	assert.False(t, ldapdn.IsDN("a@b.c"))
	assert.False(t, ldapdn.IsDN("cn=a"))
	assert.True(t, ldapdn.IsDN("cn=a,dc=x"))
}

func TestHosts(t *testing.T) {
	assert.Equal(t, []string{"a", "b"}, ldapdn.Hosts(" a , b ,"))
	assert.Equal(t, []string{"ldap"}, ldapdn.Hosts("ldap"))
}

func TestFirstAttr(t *testing.T) {
	e := ldap.NewEntry("cn=a,dc=x", map[string][]string{"mail": {"a@x"}, "givenName": {"A"}})
	assert.Equal(t, "a@x", ldapdn.FirstAttr(e, "noSuchAttr,mail"))
	assert.Equal(t, "A", ldapdn.FirstAttr(e, "noSuchAttr, givenname"))
	assert.Empty(t, ldapdn.FirstAttr(e, "noSuchAttr"))
}

func TestAttrList(t *testing.T) {
	assert.Equal(t, []string{"uid", "givenName", "mail"}, ldapdn.AttrList("uid,givenName", "", "mail,UID"))
}

func TestNormaliseUsername(t *testing.T) {
	assert.Equal(t, "jsmith", ldapdn.NormaliseUsername("JSmith", true))
	assert.Equal(t, "JSmith", ldapdn.NormaliseUsername("JSmith", false))
}

func TestFullName(t *testing.T) {
	assert.Equal(t, "ldap-dana", ldapdn.FullName("ldap-dana", "Dana Field"))
	assert.Equal(t, "Dana Field", ldapdn.FullName(" ", "Dana Field"))
}

func TestLoginNameFor(t *testing.T) {
	assert.Equal(t, "cn=a,dc=x", ldapdn.LoginNameFor("cn=a,dc=x", "a"))
	assert.Equal(t, "a", ldapdn.LoginNameFor("", "a"))
}

func TestNestedClosure(t *testing.T) {
	// BR-IAM-02-008 #3 gap: the lane directory reports direct groups only, so 008 #3 passes without --nested-groups
	// and the nested walk is proved by this test alone (contract X13 4.12).
	graph := map[string][]string{"child": {"parent"}, "parent": {"grand"}, "grand": {"child"}}
	parents := func(dn string) []string { return graph[dn] }
	assert.Equal(t, []string{"child", "parent", "grand"}, ldapdn.NestedClosure([]string{"child"}, parents, 5), "two levels and a cycle")
	assert.Equal(t, []string{"child", "parent"}, ldapdn.NestedClosure([]string{"child"}, parents, 1), "depth bound")
	assert.Empty(t, ldapdn.NestedClosure(nil, parents, 5))
}

func TestDialFirst(t *testing.T) {
	conn := &ldap.Conn{}
	var tried []string
	l, err := ldapdn.DialFirst([]string{"down", "up"}, func(h string) (*ldap.Conn, error) {
		tried = append(tried, h)
		if h == "down" {
			return nil, errors.New("dial tcp: i/o timeout")
		}
		return conn, nil
	}, "src", 2*time.Second)
	require.NoError(t, err)
	assert.Same(t, conn, l)
	assert.Equal(t, []string{"down", "up"}, tried)

	last := errors.New("last")
	l, err = ldapdn.DialFirst([]string{"a", "b"}, func(h string) (*ldap.Conn, error) {
		if h == "b" {
			return nil, last
		}
		return nil, errors.New("first")
	}, "src", time.Second)
	assert.Nil(t, l)
	assert.ErrorIs(t, err, last)
}

func TestCheckTimeout(t *testing.T) {
	require.NoError(t, ldapdn.CheckTimeout(0))
	require.NoError(t, ldapdn.CheckTimeout(300))
	err := ldapdn.CheckTimeout(301)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rule ldap.timeout_seconds")
	require.Error(t, ldapdn.CheckTimeout(-1))
}

func TestMailMatch(t *testing.T) {
	const dn = "cn=a,dc=x,dc=y"
	assert.False(t, ldapdn.MailMatch(dn, true, 1), "live DN")
	assert.True(t, ldapdn.MailMatch(dn, false, 1), "stale DN, one entry")
	assert.False(t, ldapdn.MailMatch(dn, false, 2), "stale DN, two entries")
	assert.True(t, ldapdn.MailMatch("alice", true, 1), "pre-S35 login name, one entry")
	assert.False(t, ldapdn.MailMatch(dn, false, 0), "no entry")
}

func TestCheckTimeoutWithoutEntry(t *testing.T) {
	assert.NoError(t, ldapdn.CheckTimeoutFor(0, nil, false), "0 always passes")
	err := ldapdn.CheckTimeoutFor(5, nil, false)
	require.Error(t, err, "BR-IAM-02-015 without the registry entry only 0 passes")
	assert.Contains(t, err.Error(), "timeout: rule ldap.timeout_seconds: must be 0 (instance default)")
}

func TestRepeatRequestSizeLimit(t *testing.T) {
	req := ldap.NewSearchRequest("cn=JSmith,ou=people,dc=x", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil)
	again := ldapdn.RepeatRequest(req, "ou=people,dc=x")
	assert.Equal(t, "ou=people,dc=x", again.BaseDN)
	assert.Equal(t, ldapdn.UserBaseSizeLimit, again.SizeLimit, "BR-IAM-02-015 the repeat search is bounded")
	assert.Equal(t, "cn=JSmith,ou=people,dc=x", req.BaseDN, "the first request is unchanged")
}
