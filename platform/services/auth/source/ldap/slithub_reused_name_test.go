// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldap // slithub: BR-IAM-02-015

import (
	"encoding/asn1"
	"net"
	"strconv"
	"strings"
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type x20aEntry struct{ dn, uid, mail string }

// x20aDenyOwnRead makes the double refuse every search of a user bound as himself.
var x20aDenyOwnRead bool

// x20aDirectory answers bind and search (presence, equality and OR filters) for entries; every bind succeeds but a wrong
// password of a listed entry. It is a test double of a directory, not of LDAP.
func x20aDirectory(t *testing.T, passwords map[string]string, entries ...x20aEntry) (host string, port int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	raw := func(class, tag int, parts ...any) asn1.RawValue {
		var body []byte
		for _, p := range parts {
			b, err := asn1.Marshal(p)
			assert.NoError(t, err)
			body = append(body, b...)
		}
		return asn1.RawValue{Class: class, Tag: tag, IsCompound: true, Bytes: body}
	}
	str := func(s string) []byte { return []byte(s) }
	result := func(tag, code int) asn1.RawValue {
		return raw(asn1.ClassApplication, tag, asn1.Enumerated(code), str(""), str(""))
	}
	read := func(b []byte, v any) []byte {
		rest, err := asn1.Unmarshal(b, v)
		assert.NoError(t, err)
		return rest
	}
	serve := func(c net.Conn) {
		defer c.Close()
		bound := ""
		buf := make([]byte, 0, 4096)
		chunk := make([]byte, 4096)
		for {
			var msg struct {
				ID int
				Op asn1.RawValue
			}
			rest, err := asn1.Unmarshal(buf, &msg)
			if err != nil {
				n, err := c.Read(chunk)
				if err != nil {
					return
				}
				buf = append(buf, chunk[:n]...)
				continue
			}
			buf = append(buf[:0], rest...)
			reply := func(op asn1.RawValue) {
				b, err := asn1.Marshal(raw(asn1.ClassUniversal, asn1.TagSequence, msg.ID, op))
				assert.NoError(t, err)
				_, _ = c.Write(b)
			}
			switch msg.Op.Tag {
			case 0: // bind
				var version int
				var name []byte
				var secret asn1.RawValue
				read(read(read(msg.Op.Bytes, &version), &name), &secret)
				want, listed := passwords[string(name)]
				if listed && want != string(secret.Bytes) {
					reply(result(1, 49))
				} else {
					bound = string(name)
					reply(result(1, 0))
				}
			case 3: // search
				var base []byte
				var skip, filter asn1.RawValue
				b := read(msg.Op.Bytes, &base)
				var scope asn1.Enumerated
				b = read(b, &scope)
				for range 4 { // deref, size limit, time limit, types only
					b = read(b, &skip)
				}
				read(b, &filter)
				if _, own := passwords[bound]; own && x20aDenyOwnRead {
					reply(result(5, 50)) // insufficient access
					continue
				}
				terms := []asn1.RawValue{filter}
				if filter.Tag == 1 { // OR
					terms = nil
					for rest := filter.Bytes; len(rest) > 0; {
						var term asn1.RawValue
						rest = read(rest, &term)
						terms = append(terms, term)
					}
				}
				matches := func(e x20aEntry) bool {
					for _, term := range terms {
						if term.Tag != 3 { // not an equality
							return true
						}
						var a, v []byte
						read(read(term.Bytes, &a), &v)
						if (string(a) != "uid" || e.uid == string(v)) && (string(a) != "mail" || e.mail == string(v)) {
							return true
						}
					}
					return false
				}
				found, exists := false, false
				for _, e := range entries {
					under := scope != 0 && strings.HasSuffix(e.dn, string(base))
					if !under && e.dn != string(base) {
						continue
					}
					exists = true
					if !matches(e) {
						continue
					}
					found = true
					attribute := func(name, v string) asn1.RawValue {
						return raw(asn1.ClassUniversal, asn1.TagSequence, str(name), raw(asn1.ClassUniversal, asn1.TagSet, str(v)))
					}
					reply(raw(asn1.ClassApplication, 4, str(e.dn), raw(asn1.ClassUniversal, asn1.TagSequence, attribute("uid", e.uid), attribute("mail", e.mail))))
				}
				code := 0
				if scope == 0 && !exists && !found {
					code = 32 // no such object
				}
				reply(result(5, code))
			default: // unbind
				return
			}
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	h, p, err := net.SplitHostPort(l.Addr().String())
	require.NoError(t, err)
	port, err = strconv.Atoi(p)
	require.NoError(t, err)
	return h, port
}

const (
	x20aMaryDN = "cn=mary,ou=people,dc=x"
	x20aMarkDN = "cn=mark,ou=people,dc=x"
)

// secret-scan:fixture test-only values
var x20aPasswords = map[string]string{x20aMaryDN: "mary-pw", x20aMarkDN: "mark-pw"}

func x20aSource(t *testing.T, id int64, entries ...x20aEntry) *Source {
	t.Helper()
	host, port := x20aDirectory(t, x20aPasswords, entries...)
	s := &Source{
		Host: host, Port: port, BindDN: "cn=bind,dc=x", BindPassword: "bind-pw", UserBase: "ou=people,dc=x", // secret-scan:fixture
		Filter: "(uid=%s)", AttributeUsername: "uid", AttributeMail: "mail", Enabled: true,
	}
	s.AuthSource = &auth.Source{ID: id, Type: auth.LDAP, Name: "x20a"}
	return s
}

// x20aMary is the account bound to Mary's entry under the directory user name "mlee", which later went to Mark.
func x20aMary(t *testing.T, id int64) *user_model.User {
	t.Helper()
	require.NoError(t, unittest.PrepareTestDatabase())
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: slithub_egress.DestLDAP.Key(), Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })
	u := &user_model.User{Name: "mlee", Email: "mary@x.example", LoginType: auth.LDAP, LoginSource: id, LoginName: x20aMaryDN, Passwd: "x"} // secret-scan:fixture test-only value
	require.NoError(t, user_model.CreateUser(t.Context(), u, &user_model.Meta{}))
	return u
}

var (
	x20aMaryEntry = x20aEntry{x20aMaryDN, "mary.smith", "mary@x.example"}
	x20aMarkEntry = x20aEntry{x20aMarkDN, "mlee", "mark@x.example"}
)

// TestSyncKeepsAccountOfLiveDN (contract X20a finding 1, sync door).
func TestSyncKeepsAccountOfLiveDN(t *testing.T) {
	mary := x20aMary(t, 9401)
	source := x20aSource(t, 9401, x20aMaryEntry, x20aMarkEntry)
	require.NoError(t, source.Sync(t.Context(), true))
	assert.Equal(t, x20aMaryDN, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: mary.ID}).LoginName)

	// control: once her DN is gone the account follows the directory user name, as before
	source = x20aSource(t, 9401, x20aMarkEntry)
	require.NoError(t, source.Sync(t.Context(), true))
	assert.Equal(t, x20aMarkDN, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: mary.ID}).LoginName)
}

// TestSignInKeepsAccountOfLiveDN (contract X20a finding 1, sign-in door).
func TestSignInKeepsAccountOfLiveDN(t *testing.T) {
	mary := x20aMary(t, 9402)
	source := x20aSource(t, 9402, x20aMaryEntry, x20aMarkEntry)
	assert.Nil(t, source.slithubSearchEntry(mary, mary.LoginName, x20aPasswords[x20aMarkDN], false), "Mark does not reach Mary's account")

	gone := x20aSource(t, 9402, x20aMarkEntry)
	sr := gone.slithubSearchEntry(mary, mary.LoginName, x20aPasswords[x20aMarkDN], false)
	require.NotNil(t, sr, "a DN that is gone is followed by user name")
	assert.Equal(t, x20aMarkDN, sr.DN)

	gone.BindDN, gone.BindPassword = "", ""
	assert.Nil(t, gone.slithubSearchEntry(mary, mary.LoginName, x20aPasswords[x20aMarkDN], false), "without a bind account nothing confirms the DN is gone")
}

// TestSignInOwnerOfLiveDN: an entry whose name step 1 cannot read still signs in its own holder (contract X20a finding 1).
func TestSignInOwnerOfLiveDN(t *testing.T) {
	mary := x20aMary(t, 9403)
	own := x20aEntry{x20aMaryDN, "mlee", "mary@x.example"}
	pw := x20aPasswords[x20aMaryDN]

	source := x20aSource(t, 9403, own)
	source.AttributeUsername = ""
	sr := source.slithubSearchEntry(mary, mary.LoginName, pw, false)
	require.NotNil(t, sr, "no username attribute")
	assert.Equal(t, x20aMaryDN, sr.DN)

	x20aDenyOwnRead = true
	t.Cleanup(func() { x20aDenyOwnRead = false })
	source = x20aSource(t, 9403, own)
	source.AttributesInBind = true
	sr = source.slithubSearchEntry(mary, mary.LoginName, pw, false)
	require.NotNil(t, sr, "users may not read entries")
	assert.Equal(t, x20aMaryDN, sr.DN)

	// her directory user name changed and "mlee" went to Mark: only her e-mail finds her entry
	source = x20aSource(t, 9403, x20aMaryEntry, x20aMarkEntry)
	source.AttributesInBind = true
	sr = source.slithubSearchEntry(mary, mary.LoginName, pw, false)
	require.NotNil(t, sr, "found by e-mail")
	assert.Equal(t, x20aMaryDN, sr.DN)
	assert.Nil(t, source.slithubSearchEntry(mary, mary.LoginName, x20aPasswords[x20aMarkDN], false), "Mark does not reach Mary's account")
}

// TestSignInByEmailKeepsAccountOfLiveDN (contract X20a finding 1): an e-mail no account holds does not reach the
// account that has the entry's user name.
func TestSignInByEmailKeepsAccountOfLiveDN(t *testing.T) {
	mary := x20aMary(t, 9404)
	byMail := func(entries ...x20aEntry) *Source {
		s := x20aSource(t, 9404, entries...)
		s.Filter = "(|(uid=%[1]s)(mail=%[1]s))"
		return s
	}
	got, err := byMail(x20aMaryEntry, x20aMarkEntry).Authenticate(t.Context(), nil, x20aMarkEntry.mail, x20aPasswords[x20aMarkDN])
	require.Error(t, err)
	assert.True(t, user_model.IsErrUserNotExist(err), "%v", err)
	assert.Nil(t, got)
	assert.Equal(t, x20aMaryDN, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: mary.ID}).LoginName)

	// control: once her DN is gone the same call reaches the account of that name
	got, err = byMail(x20aMarkEntry).Authenticate(t.Context(), nil, x20aMarkEntry.mail, x20aPasswords[x20aMarkDN])
	require.NoError(t, err)
	assert.Equal(t, mary.ID, got.ID)
}
