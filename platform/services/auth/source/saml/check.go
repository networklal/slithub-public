// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package saml // slithub: 0011

import (
	"encoding/base64"
	"strings"

	"github.com/beevik/etree"
)

// Names of the response checks (D10); the first failed one is logged and audited (D15).
const (
	CheckEncryption  = "encryption"
	CheckSignature   = "signature"
	CheckDestination = "destination"
	CheckAudience    = "audience"
	CheckRecipient   = "recipient"
	CheckValidation  = "validation"
	CheckNameID      = "name_id"
	CheckEmail       = "email"
)

func decodeB64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

func hasChild(el *etree.Element, tag string) bool { return el != nil && el.SelectElement(tag) != nil }

// CheckResponse reads the decoded response XML before the library parse and names the first failed check of D10,
// or "" when all pass. Audience and recipient are skipped for an encrypted assertion.
func CheckResponse(raw []byte, acsURL, entityID string, requireEncrypted bool) string {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil || doc.Root() == nil {
		return CheckValidation
	}
	root := doc.Root()
	encrypted := hasChild(root, "EncryptedAssertion")
	assertion := root.SelectElement("Assertion")
	if requireEncrypted && !encrypted {
		return CheckEncryption
	}
	rootSigned := hasChild(root, "Signature")
	if !rootSigned && !encrypted && !hasChild(assertion, "Signature") {
		return CheckSignature
	}
	if rootSigned && root.SelectAttrValue("Destination", "") != acsURL {
		return CheckDestination
	}
	if encrypted {
		return ""
	}
	if assertion == nil {
		return CheckValidation
	}
	found := false
	for _, a := range assertion.FindElements(".//Audience") {
		if strings.TrimSpace(a.Text()) == entityID {
			found = true
			break
		}
	}
	if !found {
		return CheckAudience
	}
	found = false
	for _, d := range assertion.FindElements(".//SubjectConfirmationData") {
		if d.SelectAttrValue("Recipient", "") == acsURL {
			found = true
			break
		}
	}
	if !found {
		return CheckRecipient
	}
	return ""
}
