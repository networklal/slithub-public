// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package ldapdn holds the slithub LDAP logic of contract S35: DN binding, host list and timeout, attribute lists,
// nested groups. The ldap source package imports it; it never imports services/auth.
package ldapdn

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"

	"github.com/go-ldap/ldap/v3"
)

var instance = registry.Scope{Kind: registry.ScopeInstance}

// IsDN reports whether s parses as a distinguished name of two or more RDNs (contract S35 D1).
func IsDN(s string) bool {
	if !strings.Contains(s, "=") {
		return false
	}
	dn, err := ldap.ParseDN(s)
	return err == nil && len(dn.RDNs) >= 2
}

// LoginNameFor is the login name stored for a directory account: the entry DN when known, else fallback.
func LoginNameFor(dn, fallback string) string {
	if dn != "" {
		return dn
	}
	return fallback
}

// split returns the trimmed non-empty items of a comma list.
func split(list string) []string {
	var out []string
	for _, s := range strings.Split(list, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Hosts splits the host field of a source into its hosts, tried in order (D5); a field without a comma is one host.
func Hosts(list string) []string {
	if out := split(list); len(out) > 0 {
		return out
	}
	return []string{list}
}

// Timeout is the dial and request timeout of a source: its own value in seconds, or ldap.timeout_seconds when 0.
func Timeout(sourceSeconds int) time.Duration {
	if sourceSeconds > 0 {
		return time.Duration(sourceSeconds) * time.Second
	}
	return time.Duration(registry.Int(registry.KeyLDAPTimeoutSeconds, instance)) * time.Second
}

// CheckTimeout refuses a per-source timeout outside 0 (instance default) and the maximum of ldap.timeout_seconds.
func CheckTimeout(seconds int) error {
	e, ok := registry.Lookup(registry.KeyLDAPTimeoutSeconds)
	return checkTimeout(seconds, e, ok)
}

// checkTimeout is CheckTimeout against entry e; without the entry only 0 passes (contract X13 4.12, fail closed).
func checkTimeout(seconds int, e *registry.Entry, ok bool) error {
	if seconds == 0 {
		return nil
	}
	if !ok {
		return fmt.Errorf("timeout: rule %s: must be 0 (instance default)", registry.KeyLDAPTimeoutSeconds)
	}
	if seconds < 0 || int64(seconds) > e.Max {
		return fmt.Errorf("timeout: rule %s: must be 0 (instance default) or between %d and %d seconds", e.Key, e.Min, e.Max)
	}
	return nil
}

// DialOption bounds the TCP dial of one host by the source timeout (D6).
func DialOption(sourceSeconds int) ldap.DialOpt {
	return ldap.DialWithDialer(&net.Dialer{Timeout: Timeout(sourceSeconds)})
}

func isTimeout(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "timeout") || strings.Contains(s, "timed out") || strings.Contains(s, "deadline")
}

// DialFirst dials the hosts in order and returns the first connection; each failed host writes one error log line
// naming the source, the host and the reason. When every host failed it returns the last error (D5, D6).
func DialFirst(hosts []string, dial func(string) (*ldap.Conn, error), sourceName string, timeout time.Duration) (*ldap.Conn, error) {
	err := errors.New("no LDAP host configured")
	for _, h := range hosts {
		var l *ldap.Conn
		if l, err = dial(h); err == nil {
			return l, nil
		}
		if isTimeout(err) {
			log.Error("ldap source %q: host %s: timed out after %ds", sourceName, h, int(timeout/time.Second))
		} else {
			log.Error("ldap source %q: host %s: failed: %v", sourceName, h, err)
		}
	}
	return nil, err
}

// AttrList expands comma lists of attribute names into one request list without empties or duplicates (D7).
func AttrList(lists ...string) []string {
	var out []string
	seen := map[string]bool{}
	for _, l := range lists {
		for _, a := range split(l) {
			if k := strings.ToLower(a); !seen[k] {
				seen[k] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// FirstAttr returns the first non-empty value of the attributes of a comma list (D7).
func FirstAttr(e *ldap.Entry, list string) string {
	if e == nil {
		return ""
	}
	for _, a := range split(list) {
		if v := e.GetEqualFoldAttributeValue(a); v != "" {
			return v
		}
	}
	return ""
}

// NormaliseUsername lowercases a directory user name when the source asks for it (D8).
func NormaliseUsername(name string, lower bool) string {
	if lower {
		return strings.ToLower(name)
	}
	return name
}

// FullName is the display-name attribute value when set, else the composed first and last name (D7).
func FullName(display, composed string) string {
	if strings.TrimSpace(display) != "" {
		return display
	}
	return composed
}

// NameAtDN reads the entry at dn (base scope) and returns its user name from the user-name list (D1 step 1).
func NameAtDN(l *ldap.Conn, dn, usernameList string) (string, bool) {
	sr, err := l.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", AttrList(usernameList), nil))
	if err != nil || len(sr.Entries) != 1 {
		log.Debug("ldapdn: read of the stored DN failed: %v", err)
		return "", false
	}
	name := FirstAttr(sr.Entries[0], usernameList)
	return name, name != ""
}

// SearchUser runs the attribute search req, based at the user DN; when it finds nothing it repeats it under the user
// base userBase and keeps only the entry whose DN equals the user DN without regard to case. Some directories compare
// a mixed-case base DN case-sensitively (GLAuth lowercases it), so an entry such as cn=JSmith is found only through
// its base (BR-IAM-02-007 #2). A failed repeat leaves the first, empty result: the sign-in is refused as before.
func SearchUser(l *ldap.Conn, req *ldap.SearchRequest, userBase string) (*ldap.SearchResult, error) {
	sr, err := l.Search(req)
	if err != nil || len(sr.Entries) > 0 || userBase == "" || strings.EqualFold(req.BaseDN, userBase) {
		return sr, err
	}
	all, err := l.Search(repeatRequest(req, userBase))
	if err != nil {
		log.Debug("ldapdn: search under the user base failed: %v", err)
		return sr, nil
	}
	for _, e := range all.Entries {
		if strings.EqualFold(e.DN, req.BaseDN) {
			return &ldap.SearchResult{Entries: []*ldap.Entry{e}}, nil
		}
	}
	return sr, nil
}

// userBaseSizeLimit bounds the entries the repeat search reads under the user base.
const userBaseSizeLimit = 1000 // robustness bound of the repeat search, not an operator setting (A-50)

// repeatRequest is req based at userBase and bounded by userBaseSizeLimit (contract X13 4.12).
func repeatRequest(req *ldap.SearchRequest, userBase string) *ldap.SearchRequest {
	again := *req
	again.BaseDN = userBase
	again.SizeLimit = userBaseSizeLimit
	return &again
}

// NameByEmail finds the one entry under base whose e-mail attributes hold mail and returns its user name (D1 step 3).
func NameByEmail(l *ldap.Conn, base, mailList, mail, usernameList string) (string, bool) {
	filter, ok := mailFilter(mailList, mail)
	if !ok {
		return "", false
	}
	sr, err := l.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		filter, AttrList(usernameList), nil))
	if err != nil || len(sr.Entries) != 1 {
		log.Debug("ldapdn: search by e-mail found no single entry: %v", err)
		return "", false
	}
	name := FirstAttr(sr.Entries[0], usernameList)
	return name, name != ""
}

// mailFilter is the filter matching an entry whose e-mail attributes hold mail; false when mail or the list is empty.
func mailFilter(mailList, mail string) (string, bool) {
	attrs := split(mailList)
	if mail == "" || len(attrs) == 0 {
		return "", false
	}
	var f strings.Builder
	f.WriteString("(|")
	for _, a := range attrs {
		fmt.Fprintf(&f, "(%s=%s)", a, ldap.EscapeFilter(mail))
	}
	f.WriteString(")")
	return f.String(), true
}

// MailMatch reports whether the e-mail fallback of the account binding may take an account whose stored login name
// is storedLogin (contract X12a 4.7, D-100): exactly one directory entry carries the e-mail, and the login name is not
// a DN (pre-S35 binding) or the directory no longer returns that DN.
func MailMatch(storedLogin string, dnLive bool, mailEntries int) bool {
	return mailEntries == 1 && (!IsDN(storedLogin) || !dnLive)
}

// DNExists reports whether the directory returns the entry at dn (base scope); "no such object" gives false, nil.
func DNExists(l *ldap.Conn, dn string) (bool, error) {
	sr, err := l.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		"(objectClass=*)", []string{"dn"}, nil))
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return len(sr.Entries) > 0, nil
}

// MailEntries counts the entries under base whose e-mail attributes hold mail, up to boundCandidates (a size-limit
// answer counts as boundCandidates).
func MailEntries(l *ldap.Conn, base, mailList, mail string) (int, error) {
	filter, ok := mailFilter(mailList, mail)
	if !ok {
		return 0, nil
	}
	sr, err := l.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, boundCandidates, 0, false,
		filter, []string{"dn"}, nil))
	if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return boundCandidates, nil
	}
	if err != nil {
		return 0, err
	}
	return len(sr.Entries), nil
}

// NestedClosure returns direct plus every group reached through parents, up to depth levels; cycle-safe (D9).
func NestedClosure(direct []string, parents func(dn string) []string, depth int) []string {
	seen := map[string]bool{}
	var out, level []string
	for _, g := range direct {
		if k := strings.ToLower(g); !seen[k] {
			seen[k] = true
			out = append(out, g)
			level = append(level, g)
		}
	}
	for i := 0; i < depth && len(level) > 0; i++ {
		var next []string
		for _, g := range level {
			for _, p := range parents(g) {
				if k := strings.ToLower(p); !seen[k] {
					seen[k] = true
					out = append(out, p)
					next = append(next, p)
				}
			}
		}
		level = next
	}
	return out
}

// NestedDepth is the number of nested group levels walked (ldap.nested_group_depth, D9).
func NestedDepth() int {
	return int(registry.Int(registry.KeyLDAPNestedGroupDepth, instance))
}

// MatchesFilter reports whether the entry at dn matches the LDAP filter (base scope, D9).
func MatchesFilter(l *ldap.Conn, dn, filter string) bool {
	if !strings.HasPrefix(filter, "(") {
		filter = "(" + filter + ")"
	}
	sr, err := l.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, filter, []string{"dn"}, nil))
	if err != nil {
		log.Debug("ldapdn: filter check of a group failed: %v", err)
		return false
	}
	for _, e := range sr.Entries {
		if strings.EqualFold(e.DN, dn) {
			return true
		}
	}
	return false
}
