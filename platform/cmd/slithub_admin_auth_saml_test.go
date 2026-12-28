// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd // slithub: BR-IAM-03-001

import (
	"encoding/base64"
	"encoding/pem"
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	saml_source "gitea.dev/services/auth/source/saml"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAdminAuthAddSaml(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.SecretKey, "cmd-saml-test-key"))
	certPEM, _, err := saml_source.GenerateSPKeyPair("idp", 30)
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(certPEM))
	md := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:idp"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>` + base64.StdEncoding.EncodeToString(block.Bytes) +
		`</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>` +
		`</IDPSSODescriptor></EntityDescriptor>`
	args := []string{"add-saml", "--name", "corp-saml", "--metadata-xml", md, "--require-encrypted-assertions"}

	require.NoError(t, microcmdAuthAddSaml().Run(t.Context(), args))
	src := unittest.AssertExistsAndLoadBean(t, &auth.Source{Name: "corp-saml"})
	assert.Equal(t, auth.SAML, src.Type)
	assert.True(t, src.IsActive)
	cfg := src.Cfg.(*saml_source.Source)
	assert.Equal(t, "urn:idp", cfg.IdPEntityID)
	assert.True(t, cfg.RequireEncryptedAssertions)
	assert.ErrorContains(t, microcmdAuthAddSaml().Run(t.Context(), args), "login source already exists")
}
