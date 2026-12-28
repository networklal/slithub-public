// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package saml // slithub: BR-IAM-03-002

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

const (
	testACS    = "https://sp/user/saml/corp/acs"
	testEntity = "https://sp/user/saml/corp/metadata"
	sig        = `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>`
)

func response(rootSig, dest, assertion string) []byte {
	return fmt.Appendf(nil, `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Destination="%s">%s%s</samlp:Response>`, dest, rootSig, assertion)
}

func assertion(aSig, recipient, audience string) string {
	return fmt.Sprintf(`<saml:Assertion>%s<saml:Subject><saml:SubjectConfirmation><saml:SubjectConfirmationData Recipient="%s"/></saml:SubjectConfirmation></saml:Subject>`+
		`<saml:Conditions><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion>`, aSig, recipient, audience)
}

func TestCheckResponse(t *testing.T) {
	good := assertion(sig, testACS, testEntity)
	cases := []struct {
		name    string
		raw     []byte
		encrypt bool
		want    string
	}{
		{"ok assertion signed", response("", testACS, good), false, ""},
		{"ok root signed", response(sig, testACS, assertion("", testACS, testEntity)), false, ""},
		{"encryption", response(sig, testACS, good), true, CheckEncryption},
		{"encrypted passes", response(sig, testACS, `<saml:EncryptedAssertion/>`), true, ""},
		{"signature", response("", testACS, assertion("", testACS, testEntity)), false, CheckSignature},
		{"destination", response(sig, "https://other/acs", good), false, CheckDestination},
		{"audience", response("", testACS, assertion(sig, testACS, "urn:wrong")), false, CheckAudience},
		{"recipient", response("", testACS, assertion(sig, "https://sp/user/saml/other/acs", testEntity)), false, CheckRecipient},
		{"malformed", []byte("<not xml"), false, CheckValidation},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, CheckResponse(c.raw, testACS, testEntity, c.encrypt), c.name)
	}
}

func TestCheckResponseDestination(t *testing.T) {
	t.Run("BR-IAM-03-002 #6 a response whose Destination is not the ACS URL is rejected", func(t *testing.T) {
		good := assertion(sig, testACS, testEntity)
		assert.Equal(t, CheckDestination, CheckResponse(response(sig, "https://sp/user/saml/other/acs", good), testACS, testEntity, false))
		assert.Equal(t, CheckDestination, CheckResponse(response(sig, "", good), testACS, testEntity, false), "a missing Destination")
		assert.Empty(t, CheckResponse(response(sig, testACS, good), testACS, testEntity, false))
	})
}
