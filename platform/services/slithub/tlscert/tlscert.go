// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package tlscert serves the certificate of the HTTPS listener from its two files, installs a new pair and creates
// signing requests (BR-ADMIN-08-001, contract W19-TLS part B).
package tlscert

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/contenthost"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

var (
	ActionInstall = audit_model.Define("tls_certificate_install", "Installed a TLS certificate.")
	ActionCSR     = audit_model.Define("tls_csr_create", "Created a certificate signing request.")
)

// Settings applies the configured [server] TLS options; cmd sets it, and Install refuses while it is nil.
var Settings func(*tls.Config) (*tls.Config, error)

// rename is swapped by tests to inject a failed rename.
var rename = os.Rename

const (
	handshakeTimeout = 5 * time.Second
	csrRSABits       = 3072
	csrSuffix        = ".csr"
	newSuffix        = ".slithub-new"
)

// installMu keeps two writes of this process apart: they share the names of the temporary files.
var installMu sync.Mutex

// The listener's kept pair and the file contents it was last read from.
var (
	mu                sync.Mutex
	kept              *tls.Certificate
	seenCert, seenKey []byte
)

func refuse(message string, args ...any) error {
	return util.NewInvalidArgumentErrorf(message, args...)
}

// Serve reads the pair, makes cfg answer every handshake from the files and checks that some client can connect.
func Serve(cfg *tls.Config, certFile, keyFile string) error {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	mu.Lock()
	kept, seenCert, seenKey = &pair, certPEM, keyPEM
	mu.Unlock()
	cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return current(certFile, keyFile), nil
	}
	return Usable(cfg, setting.AppDomain)
}

// current rereads both files; a half-written or broken replacement keeps the last good pair.
func current(certFile, keyFile string) *tls.Certificate {
	mu.Lock()
	defer mu.Unlock()
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return kept
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil || (bytes.Equal(certPEM, seenCert) && bytes.Equal(keyPEM, seenKey)) {
		return kept
	}
	seenCert, seenKey = certPEM, keyPEM
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		log.Error("slithub tls: the certificate files changed but are no usable pair, the last good one stays: %v", err)
		return kept
	}
	kept = &pair
	return kept
}

// Usable makes one handshake against cfg over a pipe, with a client that accepts every version and suite.
func Usable(cfg *tls.Config, serverName string) error {
	server := cfg.Clone()
	if get := server.GetCertificate; get != nil {
		server.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			hello.ServerName = serverName // no SNI for an IP address, and certmagic would look up the pipe's address
			return get(hello)
		}
	}
	var suites []uint16
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		suites = append(suites, s.ID)
	}
	serverEnd, clientEnd := net.Pipe()
	defer serverEnd.Close()
	defer clientEnd.Close()
	deadline := time.Now().Add(handshakeTimeout)
	_ = serverEnd.SetDeadline(deadline)
	_ = clientEnd.SetDeadline(deadline)
	done := make(chan error, 1)
	go func() { done <- tls.Server(serverEnd, server).Handshake() }()
	clientErr := tls.Client(clientEnd, &tls.Config{
		InsecureSkipVerify: true, // only whether versions, suites and key fit; nothing is sent
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       suites,
		CurvePreferences:   cfg.CurvePreferences,
	}).Handshake()
	if clientErr != nil {
		_ = clientEnd.Close()
	}
	if serverErr := <-done; serverErr != nil || clientErr != nil {
		return refuse("no client can connect with this certificate and the selected versions and cipher suites")
	}
	return nil
}

// prepare is the shared first part of every write: permission, stored settings and listener mode.
func prepare(ctx context.Context, doer *user_model.User) error {
	if err := allow(doer); err != nil {
		return err
	}
	// reload: a command line process that could not read the settings would treat isolation as off
	if err := slithub_setting_model.Load(ctx); err != nil {
		return err
	}
	switch {
	case setting.Protocol != setting.HTTPS:
		return util.NewAlreadyExistErrorf("This instance serves plain HTTP. The TLS certificate belongs to the proxy or tunnel in front of it.")
	case setting.EnableAcme:
		return util.NewAlreadyExistErrorf("ACME obtains and renews the certificate of this instance.")
	case setting.CertFile == "" || setting.KeyFile == "" || filepath.Clean(setting.CertFile) == filepath.Clean(setting.KeyFile):
		return util.NewAlreadyExistErrorf("[server] CERT_FILE and KEY_FILE must name two different files")
	}
	return nil
}

func allow(doer *user_model.User) error {
	if doer == nil || (!doer.IsAdmin && doer.ID != user_model.CliUserID) {
		return util.ErrPermissionDenied
	}
	return nil
}

// hostNames are the names a certificate of this instance has to cover.
func hostNames() []string {
	names := []string{setting.AppDomain}
	if contenthost.On() {
		names = append(names, "*."+setting.AppDomain)
	}
	return names
}

// activeLeaf is the leaf of the pair being served, or of the files in a process without a listener; nil without one.
func activeLeaf() *x509.Certificate {
	mu.Lock()
	serving := kept != nil
	mu.Unlock()
	if serving {
		return current(setting.CertFile, setting.KeyFile).Leaf
	}
	pair, err := tls.LoadX509KeyPair(setting.CertFile, setting.KeyFile)
	if err != nil {
		return nil
	}
	return pair.Leaf
}

func describe(leaf *x509.Certificate) map[string]any {
	if leaf == nil {
		return nil
	}
	sum := sha256.Sum256(leaf.Raw)
	return map[string]any{"fingerprint": hex.EncodeToString(sum[:]), "names": leafNames(leaf), "not_after": leaf.NotAfter.UTC().Format(time.RFC3339)}
}

func leafNames(leaf *x509.Certificate) []string {
	names := slices.Clone(leaf.DNSNames)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	return names
}

func pendingKey() ([]byte, error) {
	b, err := os.ReadFile(setting.KeyFile + csrSuffix)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// writeFile replaces path with a new file of the given mode.
func writeFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return os.WriteFile(path, data, mode)
}

type replacement struct {
	path      string
	data, old []byte
	existed   bool
	renamed   bool
	mode      os.FileMode
}

// restore drops the temporary file and puts the old bytes back, only where the file was replaced: a file that
// was not renamed over is never opened for writing.
func (r *replacement) restore() {
	_ = os.Remove(r.path + newSuffix)
	if !r.renamed {
		return
	}
	var err error
	if !r.existed {
		err = os.Remove(r.path)
	} else if err = writeFile(r.path+newSuffix, r.old, r.mode); err == nil {
		err = os.Rename(r.path+newSuffix, r.path)
	}
	if err != nil {
		log.Error("slithub tls: %s was not restored: %v", r.path, err)
	}
}

// Install checks the chain and key and replaces both files; an empty key takes the one of the signing request.
// shortcut: two installs at the same moment (console and command line) can leave files that do not match; the
// listener keeps its last good pair and the next install repairs it. Lock the files when that happens.
func Install(ctx context.Context, doer *user_model.User, chainPEM, keyPEM []byte) error {
	if err := prepare(ctx, doer); err != nil {
		return err
	}
	if len(bytes.TrimSpace(keyPEM)) == 0 {
		var err error
		if keyPEM, err = pendingKey(); err != nil {
			return err
		}
		if keyPEM == nil {
			return refuse("no private key")
		}
	}
	pair, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		return refuse("%v", err) // Go names the fault and holds no key material
	}
	chain, err := checkChain(pair.Certificate)
	if err != nil {
		return err
	}
	leaf := pair.Leaf
	if now := time.Now(); now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return refuse("the certificate is not valid now: it is valid from %s to %s", leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	names := []string{setting.AppDomain}
	if contenthost.On() {
		names = append(names, "x."+setting.AppDomain)
	}
	for i, name := range names {
		if leaf.VerifyHostname(name) != nil {
			return refuse("the certificate does not name %s", hostNames()[i])
		}
	}
	if Settings == nil {
		return errors.New("slithub tls: the listener settings are not registered")
	}
	cfg, err := Settings(&tls.Config{})
	if err != nil {
		return refuse("%v", err)
	}
	cfg.Certificates = []tls.Certificate{pair}
	if err := Usable(cfg, setting.AppDomain); err != nil {
		return err
	}
	return replace(ctx, doer, leaf, chain, keyPEM)
}

// checkChain requires each certificate to be signed by the next one and returns only the certificate blocks, so
// that nothing else of the upload reaches the world-readable file.
func checkChain(der [][]byte) ([]byte, error) {
	var out []byte
	var certs []*x509.Certificate
	for _, raw := range der {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, refuse("%v", err)
		}
		certs = append(certs, c)
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})...)
	}
	for i := 1; i < len(certs); i++ {
		if certs[i-1].CheckSignatureFrom(certs[i]) != nil {
			return nil, refuse("the chain is not in order")
		}
	}
	return out, nil
}

// replace writes both files and the audit event together: any failure puts the old bytes back.
func replace(ctx context.Context, doer *user_model.User, leaf *x509.Certificate, chainPEM, keyPEM []byte) (err error) {
	installMu.Lock()
	defer installMu.Unlock()
	before := describe(activeLeaf())
	// the key is renamed first
	files := []*replacement{
		{path: setting.KeyFile, data: keyPEM, mode: 0o600},
		{path: setting.CertFile, data: chainPEM, mode: 0o644},
	}
	for _, f := range files {
		old, err := os.ReadFile(f.path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		f.old, f.existed = old, err == nil
	}
	defer func() {
		if err != nil {
			for _, f := range files {
				f.restore()
			}
		}
	}()
	for _, f := range files {
		if err := writeFile(f.path+newSuffix, f.data, f.mode); err != nil {
			return err
		}
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_audit.RecordTx(ctx, doer, ActionInstall, audit.ScopeSystem(), before, describe(leaf)); err != nil {
			return err
		}
		for _, f := range files {
			if err := rename(f.path+newSuffix, f.path); err != nil {
				return err
			}
			f.renamed = true
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := os.Remove(setting.KeyFile + csrSuffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Warn("slithub tls: the pending key was not removed: %v", err)
	}
	return nil
}

// CreateCSR makes a new private key for a signing request, of the type of the active certificate.
func CreateCSR(ctx context.Context, doer *user_model.User) (err error) {
	if err := prepare(ctx, doer); err != nil {
		return err
	}
	var key crypto.Signer
	if leaf := activeLeaf(); leaf != nil && leaf.PublicKeyAlgorithm == x509.ECDSA {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	} else {
		key, err = rsa.GenerateKey(rand.Reader, csrRSABits)
	}
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	installMu.Lock()
	defer installMu.Unlock()
	old, err := pendingKey()
	if err != nil {
		return err
	}
	pending := &replacement{path: setting.KeyFile + csrSuffix, old: old, existed: old != nil, mode: 0o600}
	defer func() {
		if err != nil {
			pending.restore()
		}
	}()
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_audit.RecordTx(ctx, doer, ActionCSR, audit.ScopeSystem(), nil, map[string]any{"names": hostNames()}); err != nil {
			return err
		}
		if err := writeFile(pending.path+newSuffix, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), pending.mode); err != nil {
			return err
		}
		if err := rename(pending.path+newSuffix, pending.path); err != nil {
			return err
		}
		pending.renamed = true
		return nil
	})
}

// request is the signing request of the pending key, empty without one.
func request() (string, error) {
	keyPEM, err := pendingKey()
	if err != nil || keyPEM == nil {
		return "", err
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return "", errors.New("slithub tls: the pending key is not PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return "", err
	}
	tpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: setting.AppDomain}}
	for _, name := range hostNames() {
		if ip := net.ParseIP(name); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, name)
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tpl, key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// Info is what the page and the command line show; the key never leaves its file.
type Info struct {
	Mode                string // "http", "acme" or "https"
	Names               []string
	Issuer, Fingerprint string
	NotAfter            time.Time
	CSR                 string
}

// View describes the active certificate and the pending signing request.
func View(_ context.Context, doer *user_model.User) (*Info, error) {
	if err := allow(doer); err != nil {
		return nil, err
	}
	switch {
	case setting.Protocol != setting.HTTPS:
		return &Info{Mode: "http"}, nil
	case setting.EnableAcme:
		return &Info{Mode: "acme"}, nil
	}
	info := &Info{Mode: "https"}
	if leaf := activeLeaf(); leaf != nil {
		sum := sha256.Sum256(leaf.Raw)
		info.Names, info.Issuer, info.NotAfter, info.Fingerprint = leafNames(leaf), leaf.Issuer.String(), leaf.NotAfter.UTC(), hex.EncodeToString(sum[:])
	}
	csr, err := request()
	if err != nil {
		// a damaged pending key must not hide the page: its button makes a new one
		log.Error("slithub tls: the pending signing request cannot be shown: %v", err)
	}
	info.CSR = csr
	return info, nil
}
