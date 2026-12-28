// Copyright 2021 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package oauth2

import (
	"gitea.dev/models/auth"
	"gitea.dev/modules/json"
	"gitea.dev/modules/slithub/sealed" // slithub: 0016
)

// Source holds configuration for the OAuth2 login source.
type Source struct {
	auth.ConfigBase `json:"-"`

	Provider                      string
	ClientID                      string
	ClientSecret                  string
	ClientSecretEncrypt           string // the sealed form of ClientSecret, the only one stored // slithub: 0016
	OpenIDConnectAutoDiscoveryURL string
	CustomURLMapping              *CustomURLMapping
	IconURL                       string

	Scopes              []string
	RequiredClaimName   string
	RequiredClaimValue  string
	GroupClaimName      string
	AdminGroup          string
	GroupTeamMap        string
	GroupTeamMapRemoval bool
	RestrictedGroup     string

	SSHPublicKeyClaimName string
	FullNameClaimName     string
	ExternalIDClaim       string
	SlithubPKCE           bool // slithub: BR-IAM-02-040
}

// FromDB fills up an OAuth2Config from serialized format.
func (source *Source) FromDB(bs []byte) error {
	if err := json.UnmarshalHandleDoubleEncode(bs, &source); err != nil { // slithub: 0016
		return err // slithub: 0016
	} // slithub: 0016
	if source == nil { // a cfg of JSON null // slithub: 0016
		return nil // slithub: 0016
	} // slithub: 0016
	if source.ClientSecretEncrypt != "" { // no error on a wrong key: it would close the sign-in page for all sources // slithub: 0016
		source.ClientSecret = sealed.Load(source.ClientSecretEncrypt, "login_source.cfg ClientSecret") // slithub: 0016
	} // slithub: 0016
	return nil // slithub: 0016
}

// ToDB exports an OAuth2Config to a serialized format.
func (source *Source) ToDB() ([]byte, error) {
	cp := *source                                          // slithub: 0016
	sealed.Store(&cp.ClientSecretEncrypt, cp.ClientSecret) // slithub: 0016
	cp.ClientSecret = ""                                   // slithub: 0016
	return json.Marshal(&cp)                               // slithub: 0016
}

func init() {
	auth.RegisterTypeConfig(auth.OAuth2, &Source{})
}
