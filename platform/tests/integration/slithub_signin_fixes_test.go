// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package integration // slithub: BR-IAM-03-002

import (
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"strconv"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_directory_model "gitea.dev/models/slithub/directory"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/services/auth/source/ldap"
	saml_source "gitea.dev/services/auth/source/saml"
	slithub_directory "gitea.dev/services/slithub/directory"
	slithub_group "gitea.dev/services/slithub/group"
	slithub_saml "gitea.dev/services/slithub/saml"
	"gitea.dev/tests"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// x10bIdP answers an IdP SSO URL and certificate a SAML source accepts.
func x10bIdP(t *testing.T) (string, string) {
	t.Helper()
	certPEM, _, err := saml_source.GenerateSPKeyPair("idp", 30)
	require.NoError(t, err)
	return "https://idp.example.com/sso", certPEM
}

func x10bMetadata(t *testing.T) string {
	t.Helper()
	ssoURL, certPEM := x10bIdP(t)
	block, _ := pem.Decode([]byte(certPEM))
	return "<EntityDescriptor xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"urn:idp\"><IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">" +
		"<KeyDescriptor use=\"signing\"><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:X509Data><ds:X509Certificate>" + base64.StdEncoding.EncodeToString(block.Bytes) +
		"</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor><SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"" + ssoURL + "\"/>" +
		"</IDPSSODescriptor></EntityDescriptor>"
}

// x10bAdminSession signs user1 in, then gives it a two-factor row so the F6 administrator guard lets it in.
func x10bAdminSession(t *testing.T) *TestSession {
	t.Helper()
	session := loginUser(t, "user1")
	require.NoError(t, db.Insert(t.Context(), &auth_model.TwoFactor{UID: 1}))
	return session
}

func TestSlithubOrgSAMLEntryHidesPrivateOrg(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	t.Run("BR-IAM-03-002 #7 the SAML organisation entry answers 404 for a private organisation the caller cannot see", func(t *testing.T) {
		_, err := slithub_saml.CreateSource(t.Context(), user_model.NewCliUser(), "x10b-inst", x10bMetadata(t), false)
		require.NoError(t, err)
		MakeRequest(t, NewRequest(t, "GET", "/org/privated_org/saml"), http.StatusNotFound)
		loginUser(t, "user5").MakeRequest(t, NewRequest(t, "GET", "/org/privated_org/saml"), http.StatusSeeOther) // a member
		MakeRequest(t, NewRequest(t, "GET", "/org/org3/saml"), http.StatusSeeOther)                               // public
	})
}

func TestSlithubAdminDeactivatesOrgSource(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	t.Run("BR-IAM-03-002 #14 an administrator's edit that deactivates an organisation SAML source is accepted", func(t *testing.T) {
		org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
		owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
		ssoURL, certPEM := x10bIdP(t)
		require.NoError(t, slithub_saml.SaveOrgSource(t.Context(), owner, org, ssoURL, certPEM))
		src, err := slithub_saml.OrgSource(t.Context(), org.ID)
		require.NoError(t, err)
		require.NotNil(t, src)
		cfg := slithub_saml.Cfg(src)
		x10bAdminSession(t).MakeRequest(t, NewRequestWithValues(t, "POST", fmt.Sprintf("/-/admin/auths/%d", src.ID), map[string]string{
			"type": strconv.Itoa(int(auth_model.SAML)), "name": src.Name, "saml_sso_url": cfg.SSOURL, "saml_certificate": cfg.CertificatePEM,
			"saml_idp_entity_id": cfg.IdPEntityID, "slithub_signin_enabled": "on",
		}), http.StatusSeeOther)
		got, err := auth_model.GetSourceByID(t.Context(), src.ID)
		require.NoError(t, err)
		assert.False(t, got.IsActive)
		assert.Equal(t, "org-3", got.Name)
		assert.Equal(t, org.ID, slithub_saml.Cfg(got).OrgID)
	})
}

func TestSlithubSaveOrgSAMLOnSubgroup(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	t.Run("BR-IAM-03-002 #12 SaveOrgSource on a subgroup answers 404", func(t *testing.T) {
		owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
		parent := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
		sub, err := slithub_group.CreateSubgroup(t.Context(), owner, parent, slithub_group.CreateOptions{Segment: "x10b-sub"})
		require.NoError(t, err)
		ssoURL, certPEM := x10bIdP(t)
		loginUser(t, "user2").MakeRequest(t, NewRequestWithValues(t, "POST", "/org/"+sub.Name+"/settings/saml", map[string]string{
			"sso_url": ssoURL, "certificate": certPEM,
		}), http.StatusNotFound)
		src, err := slithub_saml.OrgSource(t.Context(), sub.ID)
		require.NoError(t, err)
		assert.Nil(t, src)
	})
}

func x10bLDAPPayload(src *auth_model.Source, host, password string) map[string]string {
	c := src.Cfg.(*ldap.Source)
	return map[string]string{
		"type": strconv.Itoa(int(auth_model.LDAP)), "name": src.Name, "host": host, "port": strconv.Itoa(c.Port),
		"bind_dn": c.BindDN, "bind_password": password, "user_base": c.UserBase, "filter": c.Filter,
		"attribute_username": "uid", "is_active": "on",
	}
}

func TestSlithubAdminLDAPEdit(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	admin := x10bAdminSession(t)
	newLDAP := func(t *testing.T, name string) *auth_model.Source {
		// secret-scan:fixture test-only value
		src := &auth_model.Source{Type: auth_model.LDAP, Name: name, IsActive: true, Cfg: &ldap.Source{Name: name, Host: "ldap-a", Port: 389, BindDN: "cn=svc", BindPassword: "x10b-bind", UserBase: "dc=corp", Filter: "(uid=%s)", AttributeUsername: "uid"}}
		require.NoError(t, auth_model.CreateSource(t.Context(), src))
		got, err := auth_model.GetSourceByID(t.Context(), src.ID)
		require.NoError(t, err)
		return got
	}
	stored := func(t *testing.T, id int64) *ldap.Source {
		got, err := auth_model.GetSourceByID(t.Context(), id)
		require.NoError(t, err)
		return got.Cfg.(*ldap.Source)
	}
	t.Run("BR-IAM-02-011 #5 changing the LDAP host without a new bind password is refused", func(t *testing.T) {
		src := newLDAP(t, "x10b-ldap-host")
		admin.MakeRequest(t, NewRequestWithValues(t, "POST", fmt.Sprintf("/-/admin/auths/%d", src.ID), x10bLDAPPayload(src, "ldap-evil", "")), http.StatusOK)
		c := stored(t, src.ID)
		assert.Equal(t, "ldap-a", c.Host)
		assert.Equal(t, "x10b-bind", c.BindPassword)
	})
	t.Run("BR-IAM-02-033 #4 a failed edit save keeps the stored sign-in switch", func(t *testing.T) {
		src := newLDAP(t, "x10b-ldap-switch")
		require.NoError(t, slithub_directory.SetSourceOptions(t.Context(), user_model.NewCliUser(), src.ID, optional.Some(false), optional.None[bool]()))
		resp := admin.MakeRequest(t, NewRequestWithValues(t, "POST", fmt.Sprintf("/-/admin/auths/%d", src.ID), x10bLDAPPayload(src, "ldap-evil", "")), http.StatusOK)
		box := NewHTMLParser(t, resp.Body).Find("input[name=slithub_signin_enabled]")
		require.Equal(t, 1, box.Length())
		_, checked := box.Attr("checked")
		assert.False(t, checked, "the re-render shows the stored switch")
		admin.MakeRequest(t, NewRequestWithValues(t, "POST", fmt.Sprintf("/-/admin/auths/%d", src.ID), x10bLDAPPayload(src, "ldap-a", "")), http.StatusSeeOther)
		o, err := slithub_directory_model.GetOptions(t.Context(), src.ID)
		require.NoError(t, err)
		assert.False(t, o.SigninEnabled)
	})
	t.Run("BR-IAM-02-011 #4 a non-administrator cannot read or change the bind credential through any API", func(t *testing.T) {
		src := newLDAP(t, "x10b-ldap-user")
		session := loginUser(t, "user2")
		session.MakeRequest(t, NewRequest(t, "GET", fmt.Sprintf("/-/admin/auths/%d", src.ID)), http.StatusForbidden)
		session.MakeRequest(t, NewRequestWithValues(t, "POST", fmt.Sprintf("/-/admin/auths/%d", src.ID), x10bLDAPPayload(src, "ldap-evil", "x")), http.StatusForbidden)
		MakeRequest(t, NewRequest(t, "GET", fmt.Sprintf("/api/v1/admin/auths/%d", src.ID)), http.StatusNotFound) // no REST route exposes sources
		c := stored(t, src.ID)
		assert.Equal(t, "ldap-a", c.Host)
		assert.Equal(t, "x10b-bind", c.BindPassword)
	})
}
