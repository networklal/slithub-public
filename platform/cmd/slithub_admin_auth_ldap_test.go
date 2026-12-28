// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/services/auth/source/ldap"
	"gitea.dev/services/slithub/ldapdn"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
)

// TestAddLdapTLSFlags: add-ldap fills the six TLS fields, a bad value is refused with the rule text before anything is
// saved, and update-ldap with empty values clears the fields (contract S45b section 4 #7).
func TestAddLdapTLSFlags(t *testing.T) {
	web := httptest.NewTLSServer(nil) // only its built-in test certificate is used
	defer web.Close()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: web.Certificate().Raw}), 0o600))

	run := func(stored *ldap.Source, args ...string) (*ldap.Source, error) {
		var saved *auth.Source
		save := func(_ context.Context, s *auth.Source) error { saved = s; return nil }
		a := &authService{
			initDB: func(context.Context) error { return nil }, createAuthSource: save, updateAuthSource: save,
			getAuthSourceByID: func(context.Context, int64) (*auth.Source, error) {
				return &auth.Source{ID: 1, Type: auth.LDAP, Name: "corp", IsActive: true, Cfg: stored}, nil
			},
		}
		app := &cli.Command{Flags: microcmdAuthAddLdapBindDn().Flags, Action: a.addLdapBindDn}
		args = append([]string{"ldap-test", "--name", "corp", "--security-protocol", "ldaps", "--host", "ldap.test", "--port", "636",
			"--user-search-base", "dc=test", "--user-filter", "(uid=%s)", "--email-attribute", "mail"}, args...)
		if stored != nil {
			app = &cli.Command{Flags: microcmdAuthUpdateLdapBindDn().Flags, Action: a.updateLdapBindDn}
			args = append([]string{"ldap-test", "--id", "1"}, args[13:]...)
		}
		err := app.Run(t.Context(), args)
		if saved == nil {
			return nil, err
		}
		return saved.Cfg.(*ldap.Source), err
	}

	got, err := run(nil, "--tls-ca-file", caFile, "--tls-min-version", "1.2", "--tls-max-version", "1.3", "--tls-ciphers", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256")
	require.NoError(t, err)
	assert.Equal(t, ldapdn.TLSOptions{CAFile: caFile, MinVersion: "1.2", MaxVersion: "1.3", Ciphers: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}, got.SlithubTLSOptions())

	// the built-in certificate and its key make a matching pair: all six flags of add-ldap
	keyDER, err := x509.MarshalPKCS8PrivateKey(web.TLS.Certificates[0].PrivateKey)
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "client.key")
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	got, err = run(nil, "--tls-ca-file", caFile, "--tls-min-version", "1.2", "--tls-max-version", "1.3", "--tls-ciphers", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		"--tls-client-cert-file", caFile, "--tls-client-key-file", keyFile)
	require.NoError(t, err)
	assert.Equal(t, ldapdn.TLSOptions{CAFile: caFile, MinVersion: "1.2", MaxVersion: "1.3", Ciphers: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", CertFile: caFile, KeyFile: keyFile}, got.SlithubTLSOptions())

	for want, args := range map[string][]string{
		"tls_ciphers: rule cipher: TLS_NO_SUCH_SUITE is not a TLS 1.2 cipher suite name":           {"--tls-ciphers", "TLS_NO_SUCH_SUITE"},
		"tls_client_cert_file: rule pair: set the client certificate and the key together":         {"--tls-client-cert-file", caFile},
		"tls_client_key_file: rule pair: the key does not match the certificate or cannot be read": {"--tls-client-cert-file", caFile, "--tls-client-key-file", caFile},
		"tls_client_cert_file: rule path: the path must be absolute":                               {"--tls-client-cert-file", "client.pem"},
	} {
		saved, err := run(nil, args...)
		assert.EqualError(t, err, want)
		assert.Nil(t, saved, "nothing is saved")
	}

	stored := func() *ldap.Source {
		return &ldap.Source{Name: "corp", SlithubTLSCAFile: caFile, SlithubTLSMinVersion: "1.3", SlithubTLSMaxVersion: "1.3", SlithubTLSCiphers: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", SlithubTLSCertFile: "/gone.pem", SlithubTLSKeyFile: "/gone.key"}
	}
	got, err = run(stored(), "--tls-ca-file", "", "--tls-min-version", "", "--tls-max-version", "", "--tls-ciphers", "", "--tls-client-cert-file", "", "--tls-client-key-file", "")
	require.NoError(t, err)
	assert.Equal(t, ldapdn.TLSOptions{}, got.SlithubTLSOptions(), "an empty value clears the field")

	got, err = run(stored(), "--tls-client-cert-file", "", "--tls-client-key-file", "")
	require.NoError(t, err)
	assert.Equal(t, ldapdn.TLSOptions{CAFile: caFile, MinVersion: "1.3", MaxVersion: "1.3", Ciphers: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}, got.SlithubTLSOptions(), "a flag that is not given keeps the field")
}
