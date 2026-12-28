// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldapdn

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
	"syscall"
	"unicode"
)

// TLSOptions are the TLS settings of one LDAP source (contract S45b D3): absolute file paths inside the container,
// version names and TLS 1.2 cipher suite names. The zero value keeps the system CA pool and the Go defaults.
type TLSOptions struct {
	CAFile     string
	MinVersion string
	MaxVersion string
	Ciphers    string
	CertFile   string
	KeyFile    string
}

// maxPEMFile bounds a certificate or key file read for a source; an internal robustness bound (A-50).
const maxPEMFile = 4 << 20

var (
	errCAFile = errors.New("tls_ca_file: rule certificate: the file cannot be read or holds no PEM certificate")
	errPair   = errors.New("tls_client_cert_file: rule pair: set the client certificate and the key together")
	errKey    = errors.New("tls_client_key_file: rule pair: the key does not match the certificate or cannot be read")
)

// CheckTLS is the save check of the TLS settings (D6). Every error starts with the field name and never quotes file
// content; the files are read once and nothing is kept.
func CheckTLS(o TLSOptions) error {
	_, err := TLSConfig("", false, o)
	return err
}

// TLSConfig builds the one TLS configuration of a directory connection, for LDAPS and StartTLS (D4). The files are
// read at every call, so a replaced file applies at the next sign-in or sync.
func TLSConfig(host string, skipVerify bool, o TLSOptions) (*tls.Config, error) {
	cfg := &tls.Config{ServerName: host, InsecureSkipVerify: skipVerify}
	for _, f := range [][2]string{{"tls_ca_file", o.CAFile}, {"tls_client_cert_file", o.CertFile}, {"tls_client_key_file", o.KeyFile}} {
		if f[1] != "" && !path.IsAbs(f[1]) {
			return nil, fmt.Errorf("%s: rule path: the path must be absolute", f[0])
		}
	}
	var err error
	if cfg.MinVersion, err = tlsVersion("tls_min_version", o.MinVersion); err != nil {
		return nil, err
	}
	if cfg.MaxVersion, err = tlsVersion("tls_max_version", o.MaxVersion); err != nil {
		return nil, err
	}
	if cfg.MaxVersion != 0 && cfg.MinVersion > cfg.MaxVersion {
		return nil, errors.New("tls_min_version: rule order: the minimum is above the maximum")
	}
	if cfg.CipherSuites, err = cipherSuites(o.Ciphers); err != nil {
		return nil, err
	}
	if o.CAFile != "" {
		pem, err := readPEMFile(o.CAFile)
		if err != nil {
			return nil, errCAFile
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errCAFile
		}
	}
	if (o.CertFile == "") != (o.KeyFile == "") {
		return nil, errPair
	}
	if o.CertFile != "" {
		cert, certErr := readPEMFile(o.CertFile)
		key, keyErr := readPEMFile(o.KeyFile)
		if certErr != nil || keyErr != nil {
			return nil, errKey
		}
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			return nil, errKey
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg, nil
}

func tlsVersion(field, name string) (uint16, error) {
	switch name {
	case "":
		return 0, nil // the Go default
	case "1.2":
		return tls.VersionTLS12, nil
	case "1.3":
		return tls.VersionTLS13, nil
	}
	return 0, fmt.Errorf("%s: rule version: allowed are 1.2 and 1.3", field)
}

// suiteNamePattern is the shape of a cipher suite name, its length bound included: an internal robustness constant
// no operator sets (R9, A-50).
const suiteNamePattern = `^TLS_[A-Z0-9_]{1,100}$`

// maxShownPath bounds a path that is shown again after a refused save: the usual Linux path limit, an internal
// robustness constant no operator sets (R9, A-50).
const maxShownPath = 4096

// suiteName matches a cipher suite name; other text of the field is never quoted back.
var suiteName = regexp.MustCompile(suiteNamePattern)

// ShownPath returns a submitted path setting when it may be shown again after a refused save: an absolute single-line
// path without a PEM marker. Anything else may be pasted key material and is dropped.
func ShownPath(s string) string {
	if !path.IsAbs(s) || len(s) > maxShownPath || strings.Contains(s, "-----") || strings.ContainsFunc(s, unicode.IsControl) {
		return ""
	}
	return s
}

// ShownCiphers returns a submitted cipher list when every entry has the shape of a suite name, else "".
func ShownCiphers(list string) string {
	for _, name := range split(list) {
		if !suiteName.MatchString(name) {
			return ""
		}
	}
	return list
}

// cipherSuites resolves a comma list of TLS 1.2 suite names; a blank setting is nil, the Go default. Go fixes the
// TLS 1.3 suites, so a name that only TLS 1.3 knows is refused here too.
func cipherSuites(list string) ([]uint16, error) {
	names := split(list)
	if len(names) == 0 && strings.TrimSpace(list) != "" {
		return nil, errors.New("tls_ciphers: rule cipher: the list holds no cipher suite name")
	}
	var ids []uint16
next:
	for _, name := range names {
		if !suiteName.MatchString(name) {
			return nil, errors.New("tls_ciphers: rule cipher: an entry is not a cipher suite name")
		}
		for _, s := range tls.CipherSuites() {
			if s.Name == name && s.SupportedVersions[0] <= tls.VersionTLS12 {
				ids = append(ids, s.ID)
				continue next
			}
		}
		for _, s := range tls.InsecureCipherSuites() {
			if s.Name == name {
				return nil, fmt.Errorf("tls_ciphers: rule insecure: %s is an insecure cipher suite", name)
			}
		}
		return nil, fmt.Errorf("tls_ciphers: rule cipher: %s is not a TLS 1.2 cipher suite name", name)
	}
	return ids, nil
}

// readPEMFile reads a regular file of bounded size. The one opened file is checked and read, so a rotation in between
// changes nothing; the nonblocking open and the bounded read keep a pipe or a device from blocking a sign-in or
// filling the memory.
func readPEMFile(name string) ([]byte, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPEMFile+1))
	if err == nil && len(data) > maxPEMFile {
		err = errors.New("the file is too large")
	}
	return data, err
}
