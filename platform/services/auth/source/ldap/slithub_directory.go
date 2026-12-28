// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldap // slithub: BR-IAM-02-004

import (
	"context"
	"strings"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/container"
	"gitea.dev/modules/log"
	slithub_dirgroup "gitea.dev/services/slithub/dirgroup"
	"gitea.dev/services/slithub/ldapdn"

	"github.com/go-ldap/ldap/v3"
)

// Wiring of contract S35: Go forces this package (unexported dial, realSearchEntry, listLdapGroupMemberships); the
// logic is in services/slithub/ldapdn.

func (source *Source) slithubName() string {
	if source.AuthSource == nil {
		return source.Name
	}
	return source.AuthSource.Name
}

// slithubDial tries each host of the host list with the source timeout and bounds every request (D5, D6).
func (source *Source) slithubDial() (*ldap.Conn, error) {
	timeout := ldapdn.Timeout(source.Timeout)
	l, err := ldapdn.DialFirst(ldapdn.Hosts(source.Host), func(h string) (*ldap.Conn, error) {
		cp := *source
		cp.Host = h
		return dial(&cp)
	}, source.slithubName(), timeout)
	if err != nil {
		return nil, err
	}
	l.SetTimeout(timeout)
	return l, nil
}

// slithubConnName binds as bindDN on a fresh connection and runs read on it.
func (source *Source) slithubConnName(bindDN, password string, read func(l *ldap.Conn) (string, bool)) (string, bool) {
	l, err := source.slithubDial()
	if err != nil {
		return "", false
	}
	defer l.Close()
	if err := l.Bind(bindDN, password); err != nil {
		return "", false
	}
	return read(l)
}

// slithubMailOK is the e-mail fallback gate of ldapdn.BindAccount (contract X12a 4.7, D-100): with the source's bind
// account it checks whether a stored DN is still returned and how many entries carry mail; every error refuses.
func (source *Source) slithubMailOK(mail string) func(string) bool {
	return func(stored string) bool {
		l, err := source.slithubDial()
		if err != nil {
			return false
		}
		defer l.Close()
		if err := l.Bind(source.BindDN, source.BindPassword); err != nil {
			return false
		}
		live := false
		if ldapdn.IsDN(stored) {
			if live, err = ldapdn.DNExists(l, stored); err != nil {
				return false
			}
		}
		n, err := ldapdn.MailEntries(l, source.UserBase, source.AttributeMail, mail)
		if err != nil {
			return false
		}
		return ldapdn.MailMatch(stored, live, n)
	}
}

// slithubSearchEntry finds the directory entry of an account whose login name is a DN: by the DN, then by the account
// name, then by the account e-mail; any other login name is searched as upstream does (D1).
func (source *Source) slithubSearchEntry(user *user_model.User, loginName, password string, directBind bool) *SearchResult {
	if user == nil || !ldapdn.IsDN(loginName) {
		return source.SearchEntry(loginName, password, directBind)
	}
	if password == "" {
		return nil
	}
	if name, ok := source.slithubConnName(loginName, password, func(l *ldap.Conn) (string, bool) {
		return ldapdn.NameAtDN(l, loginName, source.AttributeUsername)
	}); ok {
		if sr := source.SearchEntry(name, password, directBind); sr != nil && strings.EqualFold(sr.DN, loginName) {
			return sr
		}
	}
	// The account name may since belong to another person: an entry other than the stored DN is taken only once the
	// directory no longer holds that DN.
	sr := source.SearchEntry(user.Name, password, directBind)
	if sr != nil && strings.EqualFold(sr.DN, loginName) {
		return sr
	}
	if source.BindDN == "" || source.BindPassword == "" {
		return nil
	}
	gone := source.slithubDNGone(loginName)
	if gone && sr != nil {
		return sr
	}
	if name, ok := source.slithubConnName(source.BindDN, source.BindPassword, func(l *ldap.Conn) (string, bool) {
		return ldapdn.NameByEmail(l, source.UserBase, source.AttributeMail, user.Email, source.AttributeUsername)
	}); ok {
		if sr := source.SearchEntry(name, password, directBind); sr != nil && (gone || strings.EqualFold(sr.DN, loginName)) {
			return sr
		}
	}
	return nil
}

// slithubDNGone reports that the bind account confirms the directory no longer holds dn; without a bind account or on
// any error it answers false (BR-IAM-02-015).
func (source *Source) slithubDNGone(dn string) bool {
	if source.BindDN == "" || source.BindPassword == "" {
		return false
	}
	_, gone := source.slithubConnName(source.BindDN, source.BindPassword, func(l *ldap.Conn) (string, bool) {
		live, err := ldapdn.DNExists(l, dn)
		return "", err == nil && !live
	})
	return gone
}

// slithubNestedGroups returns the groups of the closure of the user's groups that match the group filter when the
// source accepts nested groups; otherwise groups unchanged (D9).
func (source *Source) slithubNestedGroups(l *ldap.Conn, uid string, groups container.Set[string]) container.Set[string] {
	if !source.NestedGroups || source.GroupFilter == "" {
		return groups
	}
	filter, ok := source.sanitizedGroupFilter(source.GroupFilter)
	if !ok {
		return groups
	}
	direct := source.listLdapGroupMemberships(l, uid, false).Values()
	closure := ldapdn.NestedClosure(direct, func(dn string) []string {
		return source.listLdapGroupMemberships(l, dn, false).Values()
	}, ldapdn.NestedDepth())
	out := make(container.Set[string])
	for _, g := range closure {
		if groups.Contains(g) || ldapdn.MatchesFilter(l, g, filter) {
			out.Add(g)
		}
	}
	return out
}

// slithubDirGroups is slithubDirGroupSet on the open connection l for the entry whose group attribute is uid.
func (source *Source) slithubDirGroups(l *ldap.Conn, uid string, filtered container.Set[string]) container.Set[string] {
	return source.slithubDirGroupSet(filtered,
		func(apply bool) container.Set[string] { return source.listLdapGroupMemberships(l, uid, apply) },
		func(g container.Set[string]) container.Set[string] { return source.slithubNestedGroups(l, uid, g) })
}

// slithubDirGroupSet computes the directory-group set of a periodic sync entry exactly as the sign-in does
// (SearchEntry): the filtered and nested set when a group filter is set, else the nested full membership list
// (contract X16 4.6, D-160).
func (source *Source) slithubDirGroupSet(filtered container.Set[string], list func(apply bool) container.Set[string], nested func(container.Set[string]) container.Set[string]) container.Set[string] {
	if source.GroupFilter != "" {
		return filtered
	}
	return nested(list(true))
}

// slithubSyncDirGroups replaces the directory-group memberships of usr with the groups the periodic sync reported, as
// the sign-in does (contract X13 4.8, D-112); an empty report removes them until the next sync (fail closed).
func (source *Source) slithubSyncDirGroups(ctx context.Context, usr *user_model.User, su *SearchResult) {
	if !source.GroupsEnabled || usr == nil || source.AuthSource == nil {
		return
	}
	if err := slithub_dirgroup.Sync(ctx, usr, source.AuthSource.ID, su.SlithubDirGroups.Values()); err != nil {
		log.Error("SyncExternalUsers[%s]: directory groups of user %d: %v", source.AuthSource.Name, usr.ID, err)
	}
}

// SlithubBoundAccount returns the account this source binds to the directory entry of name, found with the bind
// account before the password check (contract X13 4.11, BR-IAM-01-033); a source without a bind DN or a directory
// error gives none.
func (source *Source) SlithubBoundAccount(ctx context.Context, name string) (*user_model.User, error) {
	if source.BindDN == "" || source.AuthSource == nil {
		return nil, nil
	}
	l, err := source.slithubDial()
	if err != nil {
		return nil, nil
	}
	defer l.Close()
	if err := l.Bind(source.BindDN, source.BindPassword); err != nil {
		return nil, nil
	}
	dn, ok := source.findUserDN(l, name)
	if !ok {
		return nil, nil
	}
	return ldapdn.FindBound(ctx, source.AuthSource.ID, dn, "", nil)
}
