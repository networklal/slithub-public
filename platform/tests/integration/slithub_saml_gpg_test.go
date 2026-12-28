// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package integration // slithub: BR-IAM-03-003

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"testing"

	"gitea.dev/models/auth"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	saml_source "gitea.dev/services/auth/source/saml"
	"gitea.dev/services/slithub/saml"
	"gitea.dev/tests"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// x12IdPMetadata is IdP metadata with a fresh signing certificate (the form of metadataXML in
// services/slithub/saml/saml_test.go, copied, not imported).
func x12IdPMetadata(t *testing.T) string {
	t.Helper()
	certPEM, _, err := saml_source.GenerateSPKeyPair("idp", 30)
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(certPEM))
	return `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:idp-x12"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>` + base64.StdEncoding.EncodeToString(block.Bytes) +
		`</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>` +
		`</IDPSSODescriptor></EntityDescriptor>`
}

// TestSlithubSAMLGPGKeysOnProfile (X12-16, contract X12 4.16): the attribute step of the managed SAML sign-in maps the
// GPG keys of the assertion, and the REST profile list shows them (an extra test numbered #5, A-63).
func TestSlithubSAMLGPGKeysOnProfile(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	defer test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase)()
	t.Run("BR-IAM-03-003 #5 GPG keys of the assertion are listed by GET /api/v1/users/{name}/gpg_keys", func(t *testing.T) {
		ctx := t.Context()
		src, err := saml.CreateSource(ctx, user_model.NewCliUser(), "x12-gpg", x12IdPMetadata(t), false)
		require.NoError(t, err)

		ent, err := openpgp.NewEntity("Saml X12", "", "saml-x12@example.com", nil)
		require.NoError(t, err)
		var buf bytes.Buffer
		w, err := armor.Encode(&buf, openpgp.PublicKeyType, nil)
		require.NoError(t, err)
		require.NoError(t, ent.Serialize(w))
		require.NoError(t, w.Close())

		u := &user_model.User{Name: "saml-x12", Email: "saml-x12@example.com", LoginType: auth.SAML, LoginSource: src.ID, LoginName: "p-x12", IsActive: true}
		require.NoError(t, user_model.CreateUser(ctx, u, &user_model.Meta{}))
		require.NoError(t, saml.SyncManaged(ctx, src, u, map[string]any{"gpg_keys": buf.String()}))

		// the instance refuses anonymous API reads ("token is required"); another user's read:user token reads the list
		token := s30Token(t, 2, "x12-gpg-read", auth.AccessTokenScopeReadUser)
		resp := MakeRequest(t, NewRequest(t, "GET", "/api/v1/users/saml-x12/gpg_keys").AddTokenAuth(token.Token), http.StatusOK)
		var keys []*api.GPGKey
		DecodeJSON(t, resp, &keys)
		require.Len(t, keys, 1)
		assert.Equal(t, ent.PrimaryKey.KeyIdString(), keys[0].KeyID)
	})
}
