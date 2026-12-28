// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTLSCommandTrust(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	t.Cleanup(func() { registry.Replace(nil) })

	ca := test.NewTestCert(t, "cli-ca", test.CertOptions{CA: true})
	file := filepath.Join(t.TempDir(), "ca.pem")
	stored := func() string {
		row, has, err := slithub_setting_model.Get(t.Context(), registry.ScopeInstance, 0, registry.KeyEgressCABundle)
		require.NoError(t, err)
		if !has {
			return ""
		}
		v, ok := row.Decode()
		require.True(t, ok)
		return v.(string)
	}
	trust := func(content []byte) error {
		require.NoError(t, os.WriteFile(file, content, 0o600))
		return newSlithubTLSCommand().Run(t.Context(), []string{"tls", "trust", "--file", file})
	}
	require.NoError(t, trust(ca.PEM))
	assert.Equal(t, string(ca.PEM), stored())
	events := []*audit_model.Event{}
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", "setting_set").Find(&events))
	require.Len(t, events, 1)
	assert.Equal(t, "(gitea-cli)", events[0].ActorName)

	require.Error(t, trust([]byte("junk")))
	assert.Equal(t, string(ca.PEM), stored())
}

// TestInitDBGuardsSignIn leaves the guard on the default transport: it is set once per process.
func TestInitDBGuardsSignIn(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	old := db.GetXORMEngineForTesting()
	section := setting.CfgProvider.Section("database")
	dbType, dbPath := section.Key("DB_TYPE").String(), section.Key("PATH").String()
	database := setting.Database
	t.Cleanup(test.MockVariableValue(&setting.InstallLock, true))
	t.Cleanup(func() {
		section.Key("DB_TYPE").SetValue(dbType)
		section.Key("PATH").SetValue(dbPath)
		setting.Database = database
		if fresh := db.GetXORMEngineForTesting(); fresh != old {
			_ = fresh.Close()
		}
		db.SetDefaultEngine(context.Background(), old)
		registry.Replace(nil)
	})
	section.Key("DB_TYPE").SetValue("sqlite3")
	section.Key("PATH").SetValue(filepath.Join(t.TempDir(), "w19.db"))

	require.NoError(t, initDB(t.Context()))
	transport, ok := http.DefaultTransport.(*http.Transport)
	require.True(t, ok)
	assert.NotNil(t, transport.DialTLSContext)
}

func mockTLSSettings(t *testing.T, minVersion, maxVersion string, curves, suites []string) {
	t.Helper()
	t.Cleanup(test.MockVariableValue(&setting.SSLMinimumVersion, minVersion))
	t.Cleanup(test.MockVariableValue(&setting.SSLMaximumVersion, maxVersion))
	t.Cleanup(test.MockVariableValue(&setting.SSLCurvePreferences, curves))
	t.Cleanup(test.MockVariableValue(&setting.SSLCipherSuites, suites))
}

var tls13Suites = []string{"aes_128_gcm_sha256", "aes_256_gcm_sha384", "chacha20_poly1305_sha256"}

func TestApplyTLSSettingsRefuses(t *testing.T) {
	const gcm = "ecdhe_rsa_with_aes_128_gcm_sha256"
	for name, c := range map[string]struct {
		min, max       string
		curves, suites []string
		refused        bool
	}{
		"short version":                  {min: "1.3", refused: true},
		"unknown version":                {max: "tlsv1.4", refused: true},
		"min above max":                  {min: "tlsv1.3", max: "tlsv1.2", refused: true},
		"max below the default minimum":  {max: "tlsv1.1", refused: true},
		"unknown suite":                  {suites: []string{"no_such_suite"}, refused: true},
		"known with unknown suite":       {max: "tlsv1.2", suites: []string{gcm, "no_such_suite"}, refused: true},
		"unknown curve":                  {curves: []string{"p255"}, refused: true},
		"TLS 1.2 suite, max unset":       {suites: []string{gcm}, refused: true},
		"only TLS 1.3 suites at max 1.2": {max: "tlsv1.2", suites: tls13Suites, refused: true},
		"one TLS 1.2 suite at max 1.2":   {max: "tlsv1.2", suites: []string{gcm}},
		"the three and one TLS 1.2":      {suites: append([]string{gcm}, tls13Suites...)},
	} {
		t.Run(name, func(t *testing.T) {
			mockTLSSettings(t, c.min, c.max, c.curves, c.suites)
			_, err := applyTLSSettings(&tls.Config{})
			assert.Equal(t, c.refused, err != nil, "%v", err)
		})
	}
}

func TestApplyTLSSettingsHTTP2(t *testing.T) {
	for suite, proto := range map[string]int{"ecdhe_rsa_with_aes_128_cbc_sha": 1, "ecdhe_rsa_with_aes_128_gcm_sha256": 2} {
		mockTLSSettings(t, "", "tlsv1.2", nil, []string{suite})
		tlsConfig, err := applyTLSSettings(&tls.Config{})
		require.NoError(t, err)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		server.TLS, server.EnableHTTP2 = tlsConfig, true
		server.StartTLS()
		resp, err := server.Client().Get(server.URL)
		require.NoError(t, err, suite)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, proto, resp.ProtoMajor, suite)
		require.NoError(t, resp.Body.Close())
		server.Close()
	}

	mockTLSSettings(t, "tlsv1.0", "tlsv1.1", nil, nil)
	tlsConfig, err := applyTLSSettings(&tls.Config{})
	require.NoError(t, err)
	assert.NotContains(t, tlsConfig.NextProtos, "h2")

	mockTLSSettings(t, "tlsv1.3", "", nil, append([]string{"ecdhe_rsa_with_aes_128_cbc_sha"}, tls13Suites...))
	tlsConfig, err = applyTLSSettings(&tls.Config{})
	require.NoError(t, err)
	assert.Contains(t, tlsConfig.NextProtos, "h2")
}
