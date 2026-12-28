// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package saml holds the configuration of a SAML 2.0 login source and the response pre-checks
// (contract S19 D2, D3, D10).
package saml // slithub: 0011

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"

	"gitea.dev/models/auth"
	"gitea.dev/modules/json"
	"gitea.dev/modules/secret"
	"gitea.dev/modules/setting"

	"github.com/crewjam/saml"
)

// spKeyBits is the size of the generated SP RSA key: internal robustness constant (A-50), not an operator setting.
const spKeyBits = 2048

// serialBits is the size of the random serial number of a generated SP certificate (internal constant, A-50).
const serialBits = 128

// Source holds the configuration of a SAML login source (D3). SPKeyEncrypted is the SP private key PEM
// encrypted with SECRET_KEY; it is never shown and never logged.
type Source struct {
	auth.ConfigBase `json:"-"`

	IdPMetadataXML             string
	IdPEntityID                string
	SSOURL                     string
	CertificatePEM             string
	RequireEncryptedAssertions bool
	OrgID                      int64
	SPCertificatePEM           string
	SPKeyEncrypted             string
}

// FromDB fills up a Source from serialized format.
func (source *Source) FromDB(bs []byte) error {
	return json.UnmarshalHandleDoubleEncode(bs, &source)
}

// ToDB exports a Source to a serialized format.
func (source *Source) ToDB() ([]byte, error) {
	return json.Marshal(source)
}

func init() {
	auth.RegisterTypeConfig(auth.SAML, &Source{})
}

// SourceURLs answers the SP entity ID (metadata URL) and the ACS URL of the source named name (D6).
func SourceURLs(appURL, name string) (entityID, acsURL string) {
	base := strings.TrimSuffix(appURL, "/") + "/user/saml/" + url.PathEscape(name)
	return base + "/metadata", base + "/acs"
}

// GenerateSPKeyPair makes the SP RSA key and a self-signed certificate valid for days days; the key comes back
// encrypted with SECRET_KEY.
func GenerateSPKeyPair(commonName string, days int) (certPEM, keyEncrypted string, err error) {
	key, err := rsa.GenerateKey(rand.Reader, spKeyBits)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), serialBits))
	if err != nil {
		return "", "", err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Duration(days) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	keyEncrypted, err = secret.EncryptSecret(setting.SecretKey, string(keyPEM))
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), keyEncrypted, nil
}

// ParseCertificatePEM answers the first certificate of a PEM text.
func ParseCertificatePEM(s string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(s)))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

func (source *Source) spKey() (*rsa.PrivateKey, error) {
	keyPEM, err := secret.DecryptSecret(setting.SecretKey, source.SPKeyEncrypted)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, errors.New("SP key is not PEM")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

func (source *Source) name() string {
	if source.AuthSource == nil {
		return ""
	}
	return source.AuthSource.Name
}

// ServiceProvider builds the crewjam service provider of the source: SP key and certificate, ACS and metadata
// URLs (D6), IdP entity ID, SSO URL (HTTP-Redirect) and signing certificate. IdP-initiated responses are refused
// (D9). Library time tolerances stay at their defaults (D10, A-50).
func (source *Source) ServiceProvider(appURL string) (*saml.ServiceProvider, error) {
	key, err := source.spKey()
	if err != nil {
		return nil, fmt.Errorf("SP key: %w", err)
	}
	spCert, err := ParseCertificatePEM(source.SPCertificatePEM)
	if err != nil {
		return nil, fmt.Errorf("SP certificate: %w", err)
	}
	idpCert, err := ParseCertificatePEM(source.CertificatePEM)
	if err != nil {
		return nil, fmt.Errorf("IdP certificate: %w", err)
	}
	entityID, acs := SourceURLs(appURL, source.name())
	acsURL, err := url.Parse(acs)
	if err != nil {
		return nil, err
	}
	metaURL, err := url.Parse(entityID)
	if err != nil {
		return nil, err
	}
	idp := &saml.EntityDescriptor{
		EntityID: source.IdPEntityID,
		IDPSSODescriptors: []saml.IDPSSODescriptor{{
			SSODescriptor: saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{
				ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
				KeyDescriptors: []saml.KeyDescriptor{{
					Use:     "signing",
					KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(idpCert.Raw)}}}},
				}},
			}},
			SingleSignOnServices: []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: source.SSOURL}},
		}},
	}
	return &saml.ServiceProvider{
		EntityID:          entityID,
		Key:               key,
		Certificate:       spCert,
		MetadataURL:       *metaURL,
		AcsURL:            *acsURL,
		IDPMetadata:       idp,
		AuthnNameIDFormat: saml.PersistentNameIDFormat,
		AllowIDPInitiated: false,
	}, nil
}
