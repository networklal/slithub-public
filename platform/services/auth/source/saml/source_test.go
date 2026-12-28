// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package saml // slithub: 0011

import (
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"strings"
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testSource(t *testing.T) *Source {
	t.Cleanup(test.MockVariableValue(&setting.SecretKey, "saml-source-test-key"))
	certPEM, keyEnc, err := GenerateSPKeyPair("test", 30)
	require.NoError(t, err)
	src := &Source{IdPEntityID: "urn:idp", SSOURL: "https://idp.example.com/sso", CertificatePEM: certPEM, SPCertificatePEM: certPEM, SPKeyEncrypted: keyEnc}
	src.SetAuthSource(&auth.Source{Name: "corp", Type: auth.SAML})
	return src
}

func TestParseMetadataSource(t *testing.T) {
	src := testSource(t)
	block, _ := pem.Decode([]byte(src.CertificatePEM))
	b64 := base64.StdEncoding.EncodeToString(block.Bytes)
	md := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:test"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>` + b64 + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>` +
		`<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp/post"/>` +
		`<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp/redirect"/></IDPSSODescriptor></EntityDescriptor>`
	entityID, ssoURL, certPEM, err := ParseIdPMetadata(md)
	require.NoError(t, err)
	assert.Equal(t, "urn:test", entityID)
	assert.Equal(t, "https://idp/redirect", ssoURL)
	assert.Equal(t, strings.TrimSpace(src.CertificatePEM), strings.TrimSpace(certPEM))

	_, _, _, err = ParseIdPMetadata(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:sp"></EntityDescriptor>`)
	assert.ErrorIs(t, err, ErrNoIdPDescriptor)
}

func TestSPMetadataPostBinding(t *testing.T) {
	sp, err := testSource(t).ServiceProvider("http://localhost:3000/")
	require.NoError(t, err)
	assert.Equal(t, "http://localhost:3000/user/saml/corp/metadata", sp.EntityID)
	assert.Equal(t, "http://localhost:3000/user/saml/corp/acs", sp.AcsURL.String())
	assert.False(t, sp.AllowIDPInitiated)
	body, err := xml.Marshal(sp.Metadata())
	require.NoError(t, err)
	s := string(body)
	assert.Contains(t, s, "SPSSODescriptor")
	assert.Contains(t, s, `Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="http://localhost:3000/user/saml/corp/acs"`)
	assert.Contains(t, s, `AuthnRequestsSigned="false"`)
	assert.Contains(t, s, `WantAssertionsSigned="true"`)
}
