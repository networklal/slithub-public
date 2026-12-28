// Copyright 2014 The Gogs Authors. All rights reserved.
// Copyright 2020 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldap

import (
	"context" // slithub: 0004
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"

	"gitea.dev/modules/container"
	"gitea.dev/modules/log"
	slithub_egress "gitea.dev/modules/slithub/egress" // slithub: 0004
	"gitea.dev/services/slithub/ldapdn"               // slithub: BR-IAM-02-005

	"github.com/go-ldap/ldap/v3"
)

// SearchResult : user data
type SearchResult struct {
	Username     string   // Username
	Name         string   // Name
	Surname      string   // Surname
	Mail         string   // E-mail address
	SSHPublicKey []string // SSH Public Key
	IsAdmin      bool     // if user is administrator
	IsRestricted bool     // if user is restricted
	LowerName    string   // LowerName
	Avatar       []byte
	Groups       container.Set[string]
	DN           string // slithub: BR-IAM-02-004
	DisplayName  string // slithub: BR-IAM-02-007
	// slithub: BR-IAM-04-016 the directory groups the periodic sync gives, computed as the sign-in does
	SlithubDirGroups container.Set[string] // slithub: BR-IAM-04-016
}

func (source *Source) sanitizedUserQuery(username string) (string, bool) {
	// See http://tools.ietf.org/search/rfc4515
	badCharacters := "\x00" // slithub: BR-IAM-02-005
	if strings.ContainsAny(username, badCharacters) {
		log.Debug("'%s' contains invalid query characters. Aborting.", username)
		return "", false
	}

	return fmt.Sprintf(source.Filter, ldap.EscapeFilter(username)), true // slithub: BR-IAM-02-005
}

func (source *Source) sanitizedUserDN(username string) (string, bool) {
	// See http://tools.ietf.org/search/rfc4514: "special characters"
	badCharacters := "\x00" // slithub: BR-IAM-02-005
	if strings.ContainsAny(username, badCharacters) {
		log.Debug("'%s' contains invalid DN characters. Aborting.", username)
		return "", false
	}

	return fmt.Sprintf(source.UserDN, ldap.EscapeDN(username)), true // slithub: BR-IAM-02-005
}

func (source *Source) sanitizedGroupFilter(group string) (string, bool) {
	// See http://tools.ietf.org/search/rfc4515
	badCharacters := "\x00*\\"
	if strings.ContainsAny(group, badCharacters) {
		log.Trace("Group filter invalid query characters: %s", group)
		return "", false
	}

	return group, true
}

func (source *Source) sanitizedGroupDN(groupDn string) (string, bool) {
	// See http://tools.ietf.org/search/rfc4514: "special characters"
	badCharacters := "\x00()*\\'\"#+;<>"
	if strings.ContainsAny(groupDn, badCharacters) || strings.HasPrefix(groupDn, " ") || strings.HasSuffix(groupDn, " ") {
		log.Trace("Group DN contains invalid query characters: %s", groupDn)
		return "", false
	}

	return groupDn, true
}

func (source *Source) findUserDN(l *ldap.Conn, name string) (string, bool) {
	log.Trace("Search for LDAP user: %s", name)

	// A search for the user.
	userFilter, ok := source.sanitizedUserQuery(name)
	if !ok {
		return "", false
	}

	log.Trace("Searching for DN using filter %s and base %s", userFilter, source.UserBase)
	search := ldap.NewSearchRequest(
		source.UserBase, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0,
		false, userFilter, []string{}, nil)

	// Ensure we found a user
	sr, err := l.Search(search)
	if err != nil || len(sr.Entries) < 1 {
		log.Debug("Failed search using filter[%s]: %v", userFilter, err)
		return "", false
	} else if len(sr.Entries) > 1 {
		log.Debug("Filter '%s' returned more than one user.", userFilter)
		return "", false
	}

	userDN := sr.Entries[0].DN
	if userDN == "" {
		log.Error("LDAP search was successful, but found no DN!")
		return "", false
	}

	return userDN, true
}

func dial(source *Source) (*ldap.Conn, error) {
	if err := slithub_egress.DestLDAP.Check(context.Background(), source.Host); err != nil { // slithub: 0004
		return nil, err // slithub: 0004
	} // slithub: 0004
	log.Trace("Dialing LDAP with security protocol (%v) without verifying: %v", source.SecurityProtocol, source.SkipVerify)

	var tlsConfig *tls.Config                  // slithub: BR-IAM-02-006
	tlsConfig, err := slithubTLSConfig(source) // slithub: BR-IAM-02-006
	if err != nil {                            // slithub: BR-IAM-02-006
		return nil, fmt.Errorf("error in TLS settings: %w", err) // slithub: BR-IAM-02-006
	} // slithub: BR-IAM-02-006

	hostPort := net.JoinHostPort(source.Host, strconv.Itoa(source.Port))
	if source.SecurityProtocol == SecurityProtocolLDAPS {
		conn, err := ldap.DialURL("ldaps://"+hostPort, ldap.DialWithTLSConfig(tlsConfig), ldapdn.DialOption(source.Timeout)) // slithub: BR-IAM-02-005 BR-ADMIN-08-001
		if err != nil {                                                                                                      // slithub: BR-ADMIN-08-001
			slithub_egress.DestLDAP.Failed(source.Host, err) // slithub: BR-ADMIN-08-001
		} // slithub: BR-ADMIN-08-001
		return conn, err // slithub: BR-ADMIN-08-001
	}

	conn, err := ldap.DialURL("ldap://"+hostPort, ldapdn.DialOption(source.Timeout)) // slithub: BR-IAM-02-005
	if err != nil {
		slithub_egress.DestLDAP.Failed(source.Host, err) // slithub: BR-ADMIN-08-001
		return nil, fmt.Errorf("error during Dial: %w", err)
	}

	if source.SecurityProtocol == SecurityProtocolStartTLS {
		if err = conn.StartTLS(tlsConfig); err != nil {
			conn.Close()
			slithub_egress.DestLDAP.Failed(source.Host, err) // slithub: BR-ADMIN-08-001
			return nil, fmt.Errorf("error during StartTLS: %w", err)
		}
	}

	return conn, nil
}

func bindUser(l *ldap.Conn, userDN, passwd string) error {
	log.Trace("Binding with userDN: %s", userDN)
	err := l.Bind(userDN, passwd)
	if err != nil {
		log.Debug("LDAP auth. failed for %s, reason: %v", userDN, err)
		return err
	}
	log.Trace("Bound successfully with userDN: %s", userDN)
	return err
}

func checkAdmin(l *ldap.Conn, ls *Source, userDN string) bool {
	if ls.AdminFilter == "" {
		return false
	}
	log.Trace("Checking admin with filter %s and base %s", ls.AdminFilter, userDN)
	search := ldap.NewSearchRequest(
		userDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, ls.AdminFilter,
		[]string{ls.AttributeName},
		nil)

	sr, err := l.Search(search)

	if err != nil {
		log.Error("LDAP Admin Search with filter %s for %s failed unexpectedly! (%v)", ls.AdminFilter, userDN, err)
	} else if len(sr.Entries) < 1 {
		log.Trace("LDAP Admin Search found no matching entries.")
	} else {
		return true
	}
	return false
}

func checkRestricted(l *ldap.Conn, ls *Source, userDN string) bool {
	if ls.RestrictedFilter == "" {
		return false
	}
	if ls.RestrictedFilter == "*" {
		return true
	}
	log.Trace("Checking restricted with filter %s and base %s", ls.RestrictedFilter, userDN)
	search := ldap.NewSearchRequest(
		userDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, ls.RestrictedFilter,
		[]string{ls.AttributeName},
		nil)

	sr, err := l.Search(search)

	if err != nil {
		log.Error("LDAP Restrictred Search with filter %s for %s failed unexpectedly! (%v)", ls.RestrictedFilter, userDN, err)
	} else if len(sr.Entries) < 1 {
		log.Trace("LDAP Restricted Search found no matching entries.")
	} else {
		return true
	}
	return false
}

// List all group memberships of a user
func (source *Source) listLdapGroupMemberships(l *ldap.Conn, uid string, applyGroupFilter bool) container.Set[string] {
	ldapGroups := make(container.Set[string])

	groupFilter, ok := source.sanitizedGroupFilter(source.GroupFilter)
	if !ok {
		return ldapGroups
	}

	groupDN, ok := source.sanitizedGroupDN(source.GroupDN)
	if !ok {
		return ldapGroups
	}

	var searchFilter string
	if applyGroupFilter && groupFilter != "" {
		searchFilter = fmt.Sprintf("(&(%s)(%s=%s))", groupFilter, source.GroupMemberUID, ldap.EscapeFilter(uid))
	} else {
		searchFilter = fmt.Sprintf("(%s=%s)", source.GroupMemberUID, ldap.EscapeFilter(uid))
	}
	result, err := l.Search(ldap.NewSearchRequest(
		groupDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		searchFilter,
		[]string{},
		nil,
	))
	if err != nil {
		log.Error("Failed group search in LDAP with filter [%s]: %v", searchFilter, err)
		return ldapGroups
	}

	for _, entry := range result.Entries {
		if entry.DN == "" {
			log.Error("LDAP search was successful, but found no DN!")
			continue
		}
		ldapGroups.Add(entry.DN)
	}

	return ldapGroups
}

func (source *Source) getUserAttributeListedInGroup(entry *ldap.Entry) string {
	if strings.EqualFold(source.UserUID, "dn") {
		return entry.DN
	}

	return entry.GetAttributeValue(source.UserUID)
}

// SearchEntry : search an LDAP source if an entry (name, passwd) is valid and in the specific filter
func (source *Source) SearchEntry(name, passwd string, directBind bool) *SearchResult {
	if MockedSearchEntry != nil {
		return MockedSearchEntry(source, name, passwd, directBind)
	}
	return realSearchEntry(source, name, passwd, directBind)
}

var MockedSearchEntry func(source *Source, name, passwd string, directBind bool) *SearchResult

func realSearchEntry(source *Source, name, passwd string, directBind bool) *SearchResult {
	// See https://tools.ietf.org/search/rfc4513#section-5.1.2
	if passwd == "" {
		log.Debug("Auth. failed for %s, password cannot be empty", name)
		return nil
	}
	l, err := source.slithubDial() // slithub: BR-IAM-02-005
	if err != nil {
		log.Error("LDAP Connect error, %s:%v", source.Host, err)
		source.Enabled = false
		return nil
	}
	defer l.Close()

	var userDN string
	if directBind {
		log.Trace("LDAP will bind directly via UserDN template: %s", source.UserDN)

		var ok bool
		userDN, ok = source.sanitizedUserDN(name)

		if !ok {
			return nil
		}

		err = bindUser(l, userDN, passwd)
		if err != nil {
			return nil
		}

		if source.UserBase != "" {
			// not everyone has a CN compatible with input name so we need to find
			// the real userDN in that case

			userDN, ok = source.findUserDN(l, name)
			if !ok {
				return nil
			}
		}
	} else {
		log.Trace("LDAP will use BindDN.")

		var found bool

		if source.BindDN != "" && source.BindPassword != "" {
			err := l.Bind(source.BindDN, source.BindPassword)
			if err != nil {
				log.Debug("Failed to bind as BindDN[%s]: %v", source.BindDN, err)
				return nil
			}
			log.Trace("Bound as BindDN %s", source.BindDN)
		} else {
			log.Trace("Proceeding with anonymous LDAP search.")
		}

		userDN, found = source.findUserDN(l, name)
		if !found {
			return nil
		}
	}

	if !source.AttributesInBind {
		// binds user (checking password) before looking-up attributes in user context
		err = bindUser(l, userDN, passwd)
		if err != nil {
			return nil
		}
	}

	userFilter, ok := source.sanitizedUserQuery(name)
	if !ok {
		return nil
	}

	isAttributeSSHPublicKeySet := strings.TrimSpace(source.AttributeSSHPublicKey) != ""
	isAttributeAvatarSet := strings.TrimSpace(source.AttributeAvatar) != ""

	attribs := ldapdn.AttrList(source.AttributeUsername, source.AttributeName, source.AttributeSurname, source.AttributeMail, source.AttributeDisplayName) // slithub: BR-IAM-02-007
	if strings.TrimSpace(source.UserUID) != "" {
		attribs = append(attribs, source.UserUID)
	}
	if isAttributeSSHPublicKeySet {
		attribs = append(attribs, source.AttributeSSHPublicKey)
	}
	if isAttributeAvatarSet {
		attribs = append(attribs, source.AttributeAvatar)
	}

	log.Trace("Fetching attributes '%v', '%v', '%v', '%v', '%v', '%v', '%v' with filter '%s' and base '%s'", source.AttributeUsername, source.AttributeName, source.AttributeSurname, source.AttributeMail, source.AttributeSSHPublicKey, source.AttributeAvatar, source.UserUID, userFilter, userDN)
	search := ldap.NewSearchRequest(
		userDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, userFilter,
		attribs, nil)

	sr, err := ldapdn.SearchUser(l, search, source.UserBase) // slithub: BR-IAM-02-007
	if err != nil {
		log.Error("LDAP Search failed unexpectedly! (%v)", err)
		return nil
	} else if len(sr.Entries) < 1 {
		if directBind {
			log.Trace("User filter inhibited user login.")
		} else {
			log.Trace("LDAP Search found no matching entries.")
		}

		return nil
	}

	var sshPublicKey []string
	var Avatar []byte

	username := ldapdn.NormaliseUsername(ldapdn.FirstAttr(sr.Entries[0], source.AttributeUsername), source.LowercaseUsername) // slithub: BR-IAM-02-007
	firstname := ldapdn.FirstAttr(sr.Entries[0], source.AttributeName)                                                        // slithub: BR-IAM-02-007
	surname := ldapdn.FirstAttr(sr.Entries[0], source.AttributeSurname)                                                       // slithub: BR-IAM-02-007
	mail := ldapdn.FirstAttr(sr.Entries[0], source.AttributeMail)                                                             // slithub: BR-IAM-02-007

	if isAttributeSSHPublicKeySet {
		sshPublicKey = sr.Entries[0].GetAttributeValues(source.AttributeSSHPublicKey)
	}

	isAdmin := checkAdmin(l, source, userDN)

	var isRestricted bool
	if !isAdmin {
		isRestricted = checkRestricted(l, source, userDN)
	}

	if isAttributeAvatarSet {
		Avatar = sr.Entries[0].GetRawAttributeValue(source.AttributeAvatar)
	}

	// Check group membership
	var usersLdapGroups container.Set[string]
	if source.GroupsEnabled {
		userAttributeListedInGroup := source.getUserAttributeListedInGroup(sr.Entries[0])
		usersLdapGroups = source.listLdapGroupMemberships(l, userAttributeListedInGroup, true)
		usersLdapGroups = source.slithubNestedGroups(l, userAttributeListedInGroup, usersLdapGroups) // slithub: BR-IAM-02-008

		if source.GroupFilter != "" && len(usersLdapGroups) == 0 {
			return nil
		}
	}

	if !directBind && source.AttributesInBind {
		// binds user (checking password) after looking-up attributes in BindDN context
		err = bindUser(l, userDN, passwd)
		if err != nil {
			return nil
		}
	}

	return &SearchResult{
		LowerName:    strings.ToLower(username),
		Username:     username,
		Name:         firstname,
		Surname:      surname,
		Mail:         mail,
		SSHPublicKey: sshPublicKey,
		IsAdmin:      isAdmin,
		IsRestricted: isRestricted,
		Avatar:       Avatar,
		Groups:       usersLdapGroups,
		DN:           userDN,                                                       // slithub: BR-IAM-02-004
		DisplayName:  ldapdn.FirstAttr(sr.Entries[0], source.AttributeDisplayName), // slithub: BR-IAM-02-007
	}
}

// UsePagedSearch returns if need to use paged search
func (source *Source) UsePagedSearch() bool {
	return source.SearchPageSize > 0
}

// SearchEntries : search an LDAP source for all users matching userFilter
func (source *Source) SearchEntries() ([]*SearchResult, error) {
	l, err := source.slithubDial() // slithub: BR-IAM-02-005
	if err != nil {
		log.Error("LDAP Connect error, %s:%v", source.Host, err)
		source.Enabled = false
		return nil, err
	}
	defer l.Close()

	if source.BindDN != "" && source.BindPassword != "" {
		err := l.Bind(source.BindDN, source.BindPassword)
		if err != nil {
			log.Debug("Failed to bind as BindDN[%s]: %v", source.BindDN, err)
			return nil, err
		}
		log.Trace("Bound as BindDN %s", source.BindDN)
	} else {
		log.Trace("Proceeding with anonymous LDAP search.")
	}

	userFilter := fmt.Sprintf(source.Filter, "*")

	isAttributeSSHPublicKeySet := strings.TrimSpace(source.AttributeSSHPublicKey) != ""
	isAttributeAvatarSet := strings.TrimSpace(source.AttributeAvatar) != ""

	attribs := ldapdn.AttrList(source.AttributeUsername, source.AttributeName, source.AttributeSurname, source.AttributeMail, source.UserUID, source.AttributeDisplayName) // slithub: BR-IAM-02-007
	if isAttributeSSHPublicKeySet {
		attribs = append(attribs, source.AttributeSSHPublicKey)
	}
	if isAttributeAvatarSet {
		attribs = append(attribs, source.AttributeAvatar)
	}

	log.Trace("Fetching attributes '%v', '%v', '%v', '%v', '%v', '%v' with filter %s and base %s", source.AttributeUsername, source.AttributeName, source.AttributeSurname, source.AttributeMail, source.AttributeSSHPublicKey, source.AttributeAvatar, userFilter, source.UserBase)
	search := ldap.NewSearchRequest(
		source.UserBase, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, userFilter,
		attribs, nil)

	var sr *ldap.SearchResult
	if source.UsePagedSearch() {
		sr, err = l.SearchWithPaging(search, source.SearchPageSize)
	} else {
		sr, err = l.Search(search)
	}
	if err != nil {
		log.Error("LDAP Search failed unexpectedly! (%v)", err)
		return nil, err
	}

	result := make([]*SearchResult, 0, len(sr.Entries))

	for _, v := range sr.Entries {
		var usersLdapGroups container.Set[string]
		var dirGroups container.Set[string] // slithub: BR-IAM-04-016
		if source.GroupsEnabled {
			userAttributeListedInGroup := source.getUserAttributeListedInGroup(v)

			if source.GroupFilter != "" {
				usersLdapGroups = source.listLdapGroupMemberships(l, userAttributeListedInGroup, true)
				usersLdapGroups = source.slithubNestedGroups(l, userAttributeListedInGroup, usersLdapGroups) // slithub: BR-IAM-02-008
				if len(usersLdapGroups) == 0 {
					continue
				}
			}
			dirGroups = source.slithubDirGroups(l, userAttributeListedInGroup, usersLdapGroups) // slithub: BR-IAM-04-016

			if source.GroupTeamMap != "" || source.GroupTeamMapRemoval {
				usersLdapGroups = source.listLdapGroupMemberships(l, userAttributeListedInGroup, false)
			}
		}

		user := &SearchResult{
			Username:    ldapdn.NormaliseUsername(ldapdn.FirstAttr(v, source.AttributeUsername), source.LowercaseUsername), // slithub: BR-IAM-02-007
			Name:        ldapdn.FirstAttr(v, source.AttributeName),                                                         // slithub: BR-IAM-02-007
			Surname:     ldapdn.FirstAttr(v, source.AttributeSurname),                                                      // slithub: BR-IAM-02-007
			Mail:        ldapdn.FirstAttr(v, source.AttributeMail),                                                         // slithub: BR-IAM-02-007
			IsAdmin:     checkAdmin(l, source, v.DN),                                                                       // slithub: BR-IAM-02-007
			Groups:      usersLdapGroups,                                                                                   // slithub: BR-IAM-02-007
			DN:          v.DN,                                                                                              // slithub: BR-IAM-02-004
			DisplayName: ldapdn.FirstAttr(v, source.AttributeDisplayName),                                                  // slithub: BR-IAM-02-007
			// slithub: BR-IAM-04-016
			SlithubDirGroups: dirGroups, // slithub: BR-IAM-04-016
		}

		if !user.IsAdmin {
			user.IsRestricted = checkRestricted(l, source, v.DN)
		}

		if isAttributeSSHPublicKeySet {
			user.SSHPublicKey = v.GetAttributeValues(source.AttributeSSHPublicKey)
		}

		if isAttributeAvatarSet {
			user.Avatar = v.GetRawAttributeValue(source.AttributeAvatar)
		}

		user.LowerName = strings.ToLower(user.Username)

		result = append(result, user)
	}

	return result, nil
}
