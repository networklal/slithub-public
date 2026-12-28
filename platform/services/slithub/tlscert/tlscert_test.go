// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package tlscert

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

const host = "git.example.test"

type fixture struct {
	admin    *user_model.User
	ca       *test.TestCert
	inter    *test.TestCert
	first    *test.TestCert
	suites   []uint16 // what the stand-in for cmd.applyTLSSettings selects, with a maximum of TLS 1.2
	certFile string
	keyFile  string
}

func (f *fixture) leaf(t *testing.T, o test.CertOptions) *test.TestCert {
	o.Signer = f.inter
	return test.NewTestCert(t, "leaf", o)
}

func (f *fixture) chain(c *test.TestCert) []byte {
	return append(bytes.Clone(c.PEM), f.inter.PEM...)
}

func (f *fixture) write(t *testing.T, c *test.TestCert) {
	require.NoError(t, os.WriteFile(f.certFile, f.chain(c), 0o600))
	require.NoError(t, os.WriteFile(f.keyFile, c.KeyPEM, 0o600))
}

func (f *fixture) files(t *testing.T) []byte {
	cert, err := os.ReadFile(f.certFile)
	require.NoError(t, err)
	key, err := os.ReadFile(f.keyFile)
	require.NoError(t, err)
	return append(cert, key...)
}

func setup(t *testing.T) *fixture {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	registry.Replace(nil)
	t.Cleanup(func() { registry.Replace(nil) })
	mu.Lock()
	kept, seenCert, seenKey = nil, nil, nil
	mu.Unlock()

	dir := t.TempDir()
	f := &fixture{admin: unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1}), certFile: filepath.Join(dir, "cert.pem"), keyFile: filepath.Join(dir, "key.pem")}
	f.ca = test.NewTestCert(t, "root", test.CertOptions{CA: true})
	f.inter = test.NewTestCert(t, "inter", test.CertOptions{CA: true, Signer: f.ca})
	f.first = f.leaf(t, test.CertOptions{Names: []string{host}})
	f.write(t, f.first)
	t.Cleanup(test.MockVariableValue(&setting.Protocol, setting.HTTPS))
	t.Cleanup(test.MockVariableValue(&setting.EnableAcme, false))
	t.Cleanup(test.MockVariableValue(&setting.AppDomain, host))
	t.Cleanup(test.MockVariableValue(&setting.CertFile, f.certFile))
	t.Cleanup(test.MockVariableValue(&setting.KeyFile, f.keyFile))
	t.Cleanup(test.MockVariableValue(&Settings, func(cfg *tls.Config) (*tls.Config, error) {
		if f.suites != nil {
			cfg.MaxVersion, cfg.CipherSuites = tls.VersionTLS12, f.suites
		}
		return cfg, nil
	}))
	return f
}

// listen serves from the two files; served returns the chain a new connection gets.
func (f *fixture) listen(t *testing.T) (served func() []*x509.Certificate) {
	cfg := &tls.Config{}
	require.NoError(t, Serve(cfg, f.certFile, f.keyFile))
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()
	return func() []*x509.Certificate {
		c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{InsecureSkipVerify: true})
		require.NoError(t, err)
		defer c.Close()
		return c.ConnectionState().PeerCertificates
	}
}

func events(t *testing.T, action audit_model.Action) []*audit_model.Event {
	var evs []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(action)).Find(&evs))
	return evs
}

func TestInstall(t *testing.T) {
	f := setup(t)
	served := f.listen(t)
	require.Equal(t, f.first.Cert.Raw, served()[0].Raw)
	next := f.leaf(t, test.CertOptions{Names: []string{host}})
	before := describe(f.first.Cert)["fingerprint"].(string)
	require.NoError(t, Install(t.Context(), f.admin, f.chain(next), next.KeyPEM))
	got := served()
	require.Len(t, got, 2)
	assert.Equal(t, next.Cert.Raw, got[0].Raw)
	evs := events(t, ActionInstall)
	require.Len(t, evs, 1)
	assert.Contains(t, evs[0].Metadata, before)
	assert.Contains(t, evs[0].Metadata, describe(next.Cert)["fingerprint"].(string))
	assert.NotContains(t, evs[0].Metadata, "PRIVATE")
	if runtime.GOOS != "windows" {
		st, err := os.Stat(f.keyFile)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	}
}

func TestInstallRefuses(t *testing.T) {
	f := setup(t)
	served := f.listen(t)
	good := f.leaf(t, test.CertOptions{Names: []string{host}})
	other := f.leaf(t, test.CertOptions{Names: []string{host}})
	expired := f.leaf(t, test.CertOptions{Names: []string{host}, Expired: true})
	wrongName := f.leaf(t, test.CertOptions{Names: []string{"other.example.test"}})
	cnOnly := test.NewTestCert(t, host, test.CertOptions{Signer: f.inter})
	ecdsaLeaf := f.leaf(t, test.CertOptions{Names: []string{host}, ECDSA: true})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	before := f.files(t)

	refused := func(name string, doer *user_model.User, chain, key []byte, want error) {
		t.Helper()
		assert.ErrorIs(t, Install(t.Context(), doer, chain, key), want, name)
		assert.Equal(t, before, f.files(t), name)
		assert.Empty(t, events(t, ActionInstall), name)
		assert.Equal(t, f.first.Cert.Raw, served()[0].Raw, name)
	}
	refused("junk", f.admin, []byte("junk"), []byte("junk"), util.ErrInvalidArgument)
	refused("key of another pair", f.admin, f.chain(good), other.KeyPEM, util.ErrInvalidArgument)
	wrongOrder := append(append(bytes.Clone(good.PEM), f.ca.PEM...), f.inter.PEM...)
	refused("chain in wrong order", f.admin, wrongOrder, good.KeyPEM, util.ErrInvalidArgument)
	refused("expired", f.admin, f.chain(expired), expired.KeyPEM, util.ErrInvalidArgument)
	refused("other host", f.admin, f.chain(wrongName), wrongName.KeyPEM, util.ErrInvalidArgument)
	refused("common name only", f.admin, f.chain(cnOnly), cnOnly.KeyPEM, util.ErrInvalidArgument)
	refused("no key", f.admin, f.chain(good), nil, util.ErrInvalidArgument)
	refused("member", member, f.chain(good), good.KeyPEM, util.ErrPermissionDenied)
	f.suites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
	refused("ECDSA with an RSA suite", f.admin, f.chain(ecdsaLeaf), ecdsaLeaf.KeyPEM, util.ErrInvalidArgument)
	f.suites = nil

	t.Run("plain HTTP", func(t *testing.T) {
		defer test.MockVariableValue(&setting.Protocol, setting.HTTP)()
		refused("plain HTTP", f.admin, f.chain(good), good.KeyPEM, util.ErrAlreadyExist)
	})
	t.Run("ACME", func(t *testing.T) {
		defer test.MockVariableValue(&setting.EnableAcme, true)()
		refused("ACME", f.admin, f.chain(good), good.KeyPEM, util.ErrAlreadyExist)
	})

	isolation := &slithub_setting_model.Setting{ScopeKind: string(registry.ScopeInstance), SettingKey: registry.KeySecuritySubdomainIsolation, Value: "true"}
	require.NoError(t, db.Insert(t.Context(), isolation))
	refused("no wildcard with isolation on", f.admin, f.chain(good), good.KeyPEM, util.ErrInvalidArgument)

	// a new command line process that cannot read the settings must not go on with isolation off
	registry.Replace(nil)
	require.NoError(t, db.GetXORMEngineForTesting().DropTables(new(slithub_setting_model.Setting)))
	t.Cleanup(func() {
		require.NoError(t, db.GetXORMEngineForTesting().Sync(new(slithub_setting_model.Setting)))
	})
	err := Install(t.Context(), f.admin, f.chain(good), good.KeyPEM)
	require.Error(t, err)
	assert.False(t, errors.Is(err, util.ErrInvalidArgument))
	assert.Equal(t, before, f.files(t))
	require.Error(t, CreateCSR(t.Context(), f.admin))
	assert.NoFileExists(t, f.keyFile+csrSuffix)
}

func TestInstallRollsBack(t *testing.T) {
	f := setup(t)
	next := f.leaf(t, test.CertOptions{Names: []string{host}})
	before := f.files(t)
	calls := 0
	defer test.MockVariableValue(&rename, func(from, to string) error {
		if calls++; calls == 2 {
			return errors.New("injected")
		}
		return os.Rename(from, to)
	})()
	require.Error(t, Install(t.Context(), f.admin, f.chain(next), next.KeyPEM))
	assert.Equal(t, 2, calls)
	assert.Equal(t, before, f.files(t))
	assert.Empty(t, events(t, ActionInstall))
	assert.NoFileExists(t, f.certFile+newSuffix)
}

// Two installs at once leave a pair that fits; without the lock one takes the temporary files of the other.
func TestInstallsDoNotMix(t *testing.T) {
	f := setup(t)
	defer test.MockVariableValue(&rename, func(from, to string) error {
		if !assert.False(t, installMu.TryLock(), "every write holds the lock") {
			installMu.Unlock()
		}
		time.Sleep(50 * time.Millisecond)
		return os.Rename(from, to)
	})()
	done := make(chan error, 2)
	for range 2 {
		next := f.leaf(t, test.CertOptions{Names: []string{host}})
		go func() { done <- replace(t.Context(), f.admin, next.Cert, f.chain(next), next.KeyPEM) }()
	}
	require.NoError(t, errors.Join(<-done, <-done))
	_, err := tls.LoadX509KeyPair(f.certFile, f.keyFile)
	require.NoError(t, err)
	assert.Len(t, events(t, ActionInstall), 2)
	require.NoError(t, CreateCSR(t.Context(), f.admin))
}

// A failed temporary write leaves the live files and the pending key untouched.
func TestFailedWriteKeepsFiles(t *testing.T) {
	f := setup(t)
	next := f.leaf(t, test.CertOptions{Names: []string{host}})
	require.NoError(t, CreateCSR(t.Context(), f.admin))
	block := func(path string) {
		require.NoError(t, os.MkdirAll(filepath.Join(path+newSuffix, "x"), 0o700))
	}
	past := time.Now().Add(-time.Hour).Truncate(time.Second)
	stat := func(path string) os.FileInfo {
		require.NoError(t, os.Chtimes(path, past, past))
		st, err := os.Stat(path)
		require.NoError(t, err)
		return st
	}
	same := func(path string, was os.FileInfo) {
		st, err := os.Stat(path)
		require.NoError(t, err)
		assert.True(t, os.SameFile(was, st), path)
		assert.Equal(t, was.ModTime(), st.ModTime(), path)
	}
	certWas, keyWas, csrWas := stat(f.certFile), stat(f.keyFile), stat(f.keyFile+csrSuffix)

	block(f.certFile)
	require.Error(t, Install(t.Context(), f.admin, f.chain(next), next.KeyPEM))
	assert.Empty(t, events(t, ActionInstall))
	same(f.certFile, certWas)
	same(f.keyFile, keyWas)

	block(f.keyFile + csrSuffix)
	require.Error(t, CreateCSR(t.Context(), f.admin))
	assert.Len(t, events(t, ActionCSR), 1)
	same(f.keyFile+csrSuffix, csrWas)
}

func TestDamagedPendingKey(t *testing.T) {
	f := setup(t)
	require.NoError(t, os.WriteFile(f.keyFile+csrSuffix, []byte("junk"), 0o600))
	info, err := View(t.Context(), f.admin)
	require.NoError(t, err)
	assert.Empty(t, info.CSR)
	require.NoError(t, CreateCSR(t.Context(), f.admin))
	csrOf(t, f)
}

func TestTornPairKeepsLast(t *testing.T) {
	f := setup(t)
	served := f.listen(t)
	next := f.leaf(t, test.CertOptions{Names: []string{host}})
	require.NoError(t, os.WriteFile(f.certFile, f.chain(next), 0o600))
	assert.Equal(t, f.first.Cert.Raw, served()[0].Raw)
	require.NoError(t, os.WriteFile(f.keyFile, next.KeyPEM, 0o600))
	assert.Equal(t, next.Cert.Raw, served()[0].Raw)
}

func csrOf(t *testing.T, f *fixture) *x509.CertificateRequest {
	info, err := View(t.Context(), f.admin)
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(info.CSR))
	require.NotNil(t, block)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())
	return csr
}

func TestCSR(t *testing.T) {
	f := setup(t)
	served := f.listen(t)
	require.NoError(t, db.Insert(t.Context(), &slithub_setting_model.Setting{ScopeKind: string(registry.ScopeInstance), SettingKey: registry.KeySecuritySubdomainIsolation, Value: "true"}))
	require.NoError(t, CreateCSR(t.Context(), f.admin))
	csr := csrOf(t, f)
	assert.Equal(t, []string{host, "*." + host}, csr.DNSNames)
	assert.Equal(t, x509.RSA, csr.PublicKeyAlgorithm)
	assert.Len(t, events(t, ActionCSR), 1)

	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: csr.Subject, DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, f.inter.Cert, csr.PublicKey, f.inter.Key)
	require.NoError(t, err)
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), f.inter.PEM...)
	require.NoError(t, Install(t.Context(), f.admin, chain, nil))
	assert.Equal(t, der, served()[0].Raw)
	assert.NoFileExists(t, f.keyFile+csrSuffix)

	ecdsaLeaf := f.leaf(t, test.CertOptions{Names: []string{host, "*." + host}, ECDSA: true})
	require.NoError(t, Install(t.Context(), f.admin, f.chain(ecdsaLeaf), ecdsaLeaf.KeyPEM))
	require.NoError(t, CreateCSR(t.Context(), f.admin))
	assert.Equal(t, x509.ECDSA, csrOf(t, f).PublicKeyAlgorithm)
}

func TestServeRefusesUnusable(t *testing.T) {
	f := setup(t)
	ecdsaOnly := &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}}
	require.Error(t, Serve(ecdsaOnly, f.certFile, f.keyFile))

	// the ACME form: only GetCertificate
	cert := test.NewTestCert(t, "acme", test.CertOptions{ECDSA: true, Names: []string{host}}).TLS()
	config := func(suite uint16, onlyFor string) *tls.Config {
		return &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{suite}, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if onlyFor != "" && hello.ServerName != onlyFor {
				return nil, errors.New("no certificate")
			}
			return &cert, nil
		}}
	}
	require.Error(t, Usable(config(tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, ""), host))
	require.NoError(t, Usable(config(tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, ""), host))
	require.NoError(t, Usable(config(tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, "192.0.2.1"), "192.0.2.1"))
}
