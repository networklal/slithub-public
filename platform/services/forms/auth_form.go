// Copyright 2014 The Gogs Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package forms

import "gitea.dev/modules/web/middleware"

// AuthenticationForm form for authentication
type AuthenticationForm struct {
	middleware.FormDefaultValidator
	Type                           int    `binding:"Range(2,64)"`                    // slithub: BR-IAM-03-001
	Name                           string `binding:"Required;MaxSize(30)"`           // slithub: BR-IAM-03-001
	SamlSSOURL                     string `form:"saml_sso_url"`                      // slithub: BR-IAM-03-001
	SamlCertificate                string `form:"saml_certificate"`                  // slithub: BR-IAM-03-001
	SamlIdPEntityID                string `form:"saml_idp_entity_id"`                // slithub: BR-IAM-03-001
	SamlMetadataXML                string `form:"saml_metadata_xml"`                 // slithub: BR-IAM-03-001
	SamlRequireEncryptedAssertions bool   `form:"saml_require_encrypted_assertions"` // slithub: BR-IAM-03-001
	TwoFactorPolicy                string // slithub: BR-IAM-03-001
	IsActive                       bool   // slithub: BR-IAM-03-001
	IsSyncEnabled                  bool   // slithub: BR-IAM-03-001

	// LDAP
	Host                  string
	Port                  int
	BindDN                string
	BindPassword          string
	UserBase              string
	UserDN                string
	AttributeUsername     string
	AttributeName         string
	AttributeSurname      string
	AttributeMail         string
	AttributeSSHPublicKey string
	AttributeAvatar       string
	SSHKeysAreVerified    bool
	AttributesInBind      bool
	UsePagedSearch        bool
	SearchPageSize        int
	Filter                string
	AdminFilter           string
	GroupsEnabled         bool
	GroupDN               string
	GroupFilter           string
	GroupMemberUID        string
	UserUID               string
	RestrictedFilter      string
	AllowDeactivateAll    bool
	GroupTeamMap          string `binding:"ValidGroupTeamMap"`
	GroupTeamMapRemoval   bool
	LDAPTimeout           int    // slithub: BR-IAM-02-005
	AttributeDisplayName  string // slithub: BR-IAM-02-007
	LowercaseUsername     bool   // slithub: BR-IAM-02-007
	NestedGroups          bool   // slithub: BR-IAM-02-008
	SlithubTLSCAFile      string `form:"tls_ca_file"`          // slithub: BR-IAM-02-006
	SlithubTLSMinVersion  string `form:"tls_min_version"`      // slithub: BR-IAM-02-006
	SlithubTLSMaxVersion  string `form:"tls_max_version"`      // slithub: BR-IAM-02-006
	SlithubTLSCiphers     string `form:"tls_ciphers"`          // slithub: BR-IAM-02-006
	SlithubTLSCertFile    string `form:"tls_client_cert_file"` // slithub: BR-IAM-02-006
	SlithubTLSKeyFile     string `form:"tls_client_key_file"`  // slithub: BR-IAM-02-006

	// SMTP
	SMTPAuth         string
	SMTPHost         string
	SMTPPort         int
	AllowedDomains   string
	SecurityProtocol int `binding:"Range(0,2)"`
	TLS              bool
	SkipVerify       bool
	SMTPSkipVerify   bool `form:"smtp_skip_verify"` // slithub: BR-IAM-02-006
	HeloHostname     string
	DisableHelo      bool
	ForceSMTPS       bool

	// PAM
	PAMServiceName string
	PAMEmailDomain string

	// Oauth2 & OIDC
	Oauth2Provider                string
	Oauth2Key                     string
	Oauth2Secret                  string
	OpenIDConnectAutoDiscoveryURL string
	Oauth2UseCustomURL            bool
	Oauth2TokenURL                string
	Oauth2AuthURL                 string
	Oauth2ProfileURL              string
	Oauth2EmailURL                string
	Oauth2IconURL                 string
	Oauth2Tenant                  string
	Oauth2Scopes                  string
	Oauth2RequiredClaimName       string
	Oauth2RequiredClaimValue      string
	Oauth2GroupClaimName          string
	Oauth2AdminGroup              string
	Oauth2RestrictedGroup         string
	Oauth2GroupTeamMap            string `binding:"ValidGroupTeamMap"`
	Oauth2GroupTeamMapRemoval     bool
	Oauth2SSHPublicKeyClaimName   string
	Oauth2FullNameClaimName       string
	OpenIDConnectExternalIDClaim  string
	SlithubOAuth2PKCE             bool `form:"oauth2_pkce"`          // slithub: BR-IAM-02-040
	SlithubOAuth2RemoveSecret     bool `form:"oauth2_remove_secret"` // slithub: BR-IAM-02-040

	// SSPI
	SSPIAutoCreateUsers      bool
	SSPIAutoActivateUsers    bool
	SSPIStripDomainNames     bool
	SSPISeparatorReplacement string `binding:"TrimSpace;AlphaDashDot;MaxSize(5)"`
	SSPIDefaultLanguage      string
}
