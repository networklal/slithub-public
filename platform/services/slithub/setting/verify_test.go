// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testCAPEM(t *testing.T) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "s48 test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// contract S48 D11 (2): the receiver half runs once per write path of logforward.ca_bundle and nowhere else.
func TestVerifyOnWriteOnlyCABundle(t *testing.T) {
	prepare(t)
	calls := 0
	t.Cleanup(test.MockVariableValue(&registry.CABundleVerify, func(context.Context, string) error { calls++; return nil }))
	admin := user(t, 1)
	ca := testCAPEM(t)
	key := registry.KeyLogforwardCABundle

	_, err := Set(t.Context(), admin, ScopeInstance(), key, ca)
	require.NoError(t, err)
	assert.Equal(t, 1, calls, "Set")
	require.NoError(t, SetMany(t.Context(), admin, ScopeInstance(), map[string]any{key: ca}))
	assert.Equal(t, 2, calls, "SetMany")
	require.NoError(t, SetManyAs(t.Context(), admin, ScopeInstance(), map[string]any{key: ca}, nil))
	assert.Equal(t, 3, calls, "SetManyAs")
	doc := &structs.SlithubSettingsDocument{Version: documentVersion, Settings: []structs.SlithubSettingsDocumentItem{{Scope: "instance", Key: key, Value: ca}}}
	_, err = Apply(t.Context(), admin, doc, true)
	require.NoError(t, err)
	assert.Equal(t, 4, calls, "Apply")

	// none for other keys, none for an empty value
	_, err = Set(t.Context(), admin, ScopeInstance(), registry.KeyAuditVerifyPageSize, float64(50))
	require.NoError(t, err)
	_, err = Set(t.Context(), admin, ScopeInstance(), key, "")
	require.NoError(t, err)
	assert.Equal(t, 4, calls, "other key and empty value")

	// none from Decode or Load
	require.NoError(t, slithub_setting_model.Load(t.Context()))
	assert.Equal(t, 4, calls, "Load")

	// a refusal of the receiver half stops the write before any row changes
	t.Cleanup(test.MockVariableValue(&registry.CABundleVerify, func(context.Context, string) error { return assert.AnError }))
	_, err = Set(t.Context(), admin, ScopeInstance(), key, ca)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "value: ")
}

// A refused bundle leaves no row and no setting_set event (SEC-S48a).
func TestRefusedCABundleNotStoredNorAudited(t *testing.T) {
	prepare(t)
	admin := user(t, 1)
	ca := testCAPEM(t)
	events := func() int64 {
		n, err := db.GetEngine(t.Context()).Count(new(audit_model.Event))
		require.NoError(t, err)
		return n
	}
	before := events()
	for _, in := range []string{
		"s48marker\n" + ca,
		strings.Replace(ca, "-----\n", "-----\nNote: s48marker\n\n", 1),
	} {
		_, err := Set(t.Context(), admin, ScopeInstance(), registry.KeyLogforwardCABundle, in)
		require.ErrorContains(t, err, "is not a CA certificate")
		assert.NotContains(t, err.Error(), "s48marker")
	}
	rows, err := db.GetEngine(t.Context()).Where("setting_key = ?", registry.KeyLogforwardCABundle).Count(new(slithub_setting_model.Setting))
	require.NoError(t, err)
	assert.Zero(t, rows)
	assert.Equal(t, before, events())
	_, err = Set(t.Context(), admin, ScopeInstance(), registry.KeyLogforwardCABundle, ca)
	require.NoError(t, err)
	assert.Greater(t, events(), before, "a clean bundle is audited")
}

// contract S50 4.7: true is refused without a content host; false always passes.
func TestVerifyOnWriteIsolation(t *testing.T) {
	prepare(t)
	admin := user(t, 1)
	key := registry.KeySecuritySubdomainIsolation
	_, err := Set(t.Context(), admin, ScopeInstance(), key, true)
	require.ErrorContains(t, err, "value: rule subdomain_isolation: ")
	assert.ErrorContains(t, err, "no content host")
	rows, err := db.GetEngine(t.Context()).Where("setting_key = ?", key).Count(new(slithub_setting_model.Setting))
	require.NoError(t, err)
	assert.Zero(t, rows)
	_, err = Set(t.Context(), admin, ScopeInstance(), key, false)
	require.NoError(t, err)
}
