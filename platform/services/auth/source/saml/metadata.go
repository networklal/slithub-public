// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package saml // slithub: 0011

import (
	"encoding/pem"
	"errors"
	"strings"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
)

// ErrNoIdPDescriptor answers metadata without an IdP SSO descriptor, HTTP-Redirect SSO service or signing certificate.
var ErrNoIdPDescriptor = errors.New("the metadata has no IdP SSO descriptor")

// ParseIdPMetadata reads the entity ID, the HTTP-Redirect SSO URL and the first signing certificate (as PEM) from
// pasted IdP metadata XML (D4).
func ParseIdPMetadata(metadataXML string) (entityID, ssoURL, certPEM string, err error) {
	ed, err := samlsp.ParseMetadata([]byte(metadataXML))
	if err != nil || ed == nil || len(ed.IDPSSODescriptors) == 0 {
		return "", "", "", ErrNoIdPDescriptor
	}
	d := ed.IDPSSODescriptors[0]
	for _, s := range d.SingleSignOnServices {
		if s.Binding == saml.HTTPRedirectBinding {
			ssoURL = s.Location
			break
		}
	}
	for _, k := range d.KeyDescriptors {
		if (k.Use == "" || k.Use == "signing") && len(k.KeyInfo.X509Data.X509Certificates) > 0 {
			b64 := strings.Join(strings.Fields(k.KeyInfo.X509Data.X509Certificates[0].Data), "")
			der, decErr := decodeB64(b64)
			if decErr != nil {
				continue
			}
			certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
			break
		}
	}
	if ssoURL == "" || certPEM == "" {
		return "", "", "", ErrNoIdPDescriptor
	}
	return ed.EntityID, ssoURL, certPEM, nil
}
