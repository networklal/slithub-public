// Copyright 2021 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldap

import (
	"strings"

	"gitea.dev/models/auth"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/secret"
	"gitea.dev/modules/setting"

	slithub_bindcred "gitea.dev/modules/slithub/bindcred" // slithub: BR-IAM-02-011
)

// .____     ________      _____ __________
// |    |    \______ \    /  _  \\______   \
// |    |     |    |  \  /  /_\  \|     ___/
// |    |___  |    `   \/    |    \    |
// |_______ \/_______  /\____|__  /____|
//         \/        \/         \/

// Package ldap provide functions & structure to query a LDAP ldap directory
// For now, it's mainly tested again an MS Active Directory service, see README.md for more information

// Source Basic LDAP authentication service
type Source struct {
	auth.ConfigBase `json:"-"`

	Name                  string // canonical name (ie. corporate.ad)
	Host                  string // LDAP host
	Port                  int    // port number
	SecurityProtocol      SecurityProtocol
	SkipVerify            bool
	BindDN                string // DN to bind with
	BindPasswordEncrypt   string // Encrypted Bind BN password
	BindPassword          string // Bind DN password
	BindDNEncrypt         string // slithub: BR-IAM-02-011
	UserBase              string // Base search path for users
	UserDN                string // Template for the DN of the user for simple auth
	AttributeUsername     string // Username attribute
	AttributeName         string // First name attribute
	AttributeSurname      string // Surname attribute
	AttributeMail         string // E-mail attribute
	AttributesInBind      bool   // fetch attributes in bind context (not user)
	AttributeSSHPublicKey string // LDAP SSH Public Key attribute
	AttributeAvatar       string
	SSHKeysAreVerified    bool   // true if SSH keys in LDAP are verified
	SearchPageSize        uint32 // Search with paging page size
	Filter                string // Query filter to validate entry
	AdminFilter           string // Query filter to check if user is admin
	RestrictedFilter      string // Query filter to check if user is restricted
	Enabled               bool   // if this source is disabled
	AllowDeactivateAll    bool   // Allow an empty search response to deactivate all users from this source
	GroupsEnabled         bool   // if the group checking is enabled
	GroupDN               string // Group Search Base
	GroupFilter           string // Group Name Filter
	GroupMemberUID        string // Group Attribute containing array of UserUID
	GroupTeamMap          string // Map LDAP groups to teams
	GroupTeamMapRemoval   bool   // Remove user from teams which are synchronized and user is not a member of the corresponding LDAP group
	UserUID               string // User Attribute listed in Group
	Timeout               int    // slithub: BR-IAM-02-005
	AttributeDisplayName  string // slithub: BR-IAM-02-007
	LowercaseUsername     bool   // slithub: BR-IAM-02-007
	NestedGroups          bool   // slithub: BR-IAM-02-008
	SlithubTLSCAFile      string // slithub: BR-IAM-02-006
	SlithubTLSMinVersion  string // slithub: BR-IAM-02-006
	SlithubTLSMaxVersion  string // slithub: BR-IAM-02-006
	SlithubTLSCiphers     string // slithub: BR-IAM-02-006
	SlithubTLSCertFile    string // slithub: BR-IAM-02-006
	SlithubTLSKeyFile     string // slithub: BR-IAM-02-006
}

// FromDB fills up a LDAPConfig from serialized format.
func (source *Source) FromDB(bs []byte) error {
	err := json.UnmarshalHandleDoubleEncode(bs, &source)
	if err != nil {
		return err
	}
	if source.BindPasswordEncrypt != "" {
		source.BindPassword, err = secret.DecryptSecret(setting.SecretKey, source.BindPasswordEncrypt)
		if err != nil {
			log.Error("Unable to decrypt bind password for LDAP source, maybe SECRET_KEY is wrong: %v", err)
		}
		source.BindPasswordEncrypt = ""
	}
	source.BindDN = slithub_bindcred.Open(source.BindDNEncrypt, source.BindDN) // slithub: BR-IAM-02-011
	source.BindDNEncrypt = ""                                                  // slithub: BR-IAM-02-011
	return nil
}

// ToDB exports a LDAPConfig to a serialized format.
func (source *Source) ToDB() ([]byte, error) {
	var err error
	source.BindPasswordEncrypt, err = secret.EncryptSecret(setting.SecretKey, source.BindPassword)
	if err != nil {
		return nil, err
	}
	source.BindPassword = ""
	enc, err := slithub_bindcred.Seal(source.BindDN) // slithub: BR-IAM-02-011
	if err != nil {                                  // slithub: BR-IAM-02-011
		return nil, err // slithub: BR-IAM-02-011
	} // slithub: BR-IAM-02-011
	cp := *source                         // slithub: BR-IAM-02-011
	cp.BindDN, cp.BindDNEncrypt = "", enc // slithub: BR-IAM-02-011
	return json.Marshal(&cp)              // slithub: BR-IAM-02-011
}

// SecurityProtocolName returns the name of configured security
// protocol.
func (source *Source) SecurityProtocolName() string {
	return SecurityProtocolNames[source.SecurityProtocol]
}

// IsSkipVerify returns if SkipVerify is set
func (source *Source) IsSkipVerify() bool {
	return source.SkipVerify
}

// HasTLS returns if HasTLS
func (source *Source) HasTLS() bool {
	return source.SecurityProtocol > SecurityProtocolUnencrypted
}

// UseTLS returns if UseTLS
func (source *Source) UseTLS() bool {
	return source.SecurityProtocol != SecurityProtocolUnencrypted
}

// ProvidesSSHKeys returns if this source provides SSH Keys
func (source *Source) ProvidesSSHKeys() bool {
	return strings.TrimSpace(source.AttributeSSHPublicKey) != ""
}

func init() {
	auth.RegisterTypeConfig(auth.LDAP, &Source{})
	auth.RegisterTypeConfig(auth.DLDAP, &Source{})
}
