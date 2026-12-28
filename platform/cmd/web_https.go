// Copyright 2021 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd

import (
	"cmp" // slithub: BR-ADMIN-08-004
	"crypto/tls"
	"errors" // slithub: BR-ADMIN-08-004
	"fmt"    // slithub: BR-ADMIN-08-004
	"net/http"
	"slices" // slithub: BR-ADMIN-08-004
	"strings"

	"gitea.dev/modules/graceful"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	slithub_tlscert "gitea.dev/services/slithub/tlscert" // slithub: BR-ADMIN-08-001
)

var tlsVersionStringMap = map[string]uint16{
	"tlsv1.0": tls.VersionTLS10,
	"tlsv1.1": tls.VersionTLS11,
	"tlsv1.2": tls.VersionTLS12,
	"tlsv1.3": tls.VersionTLS13,
}

// toTLSVersion returns 0 when unset, which keeps the crypto/tls default // slithub: BR-ADMIN-08-004
func toTLSVersion(version string) (uint16, error) { // slithub: BR-ADMIN-08-004
	name := strings.TrimSpace(strings.ToLower(version)) // slithub: BR-ADMIN-08-004
	tlsVersion, ok := tlsVersionStringMap[name]         // slithub: BR-ADMIN-08-004
	if !ok && name != "" {                              // slithub: BR-ADMIN-08-004
		return 0, fmt.Errorf("unknown TLS version %q; use tlsv1.0, tlsv1.1, tlsv1.2 or tlsv1.3", version) // slithub: BR-ADMIN-08-004
	} // slithub: BR-ADMIN-08-004
	return tlsVersion, nil // slithub: BR-ADMIN-08-004
}

var curveStringMap = map[string]tls.CurveID{
	"x25519":             tls.X25519,
	"p256":               tls.CurveP256,
	"p384":               tls.CurveP384,
	"p521":               tls.CurveP521,
	"mlkem1024":          tls.MLKEM1024,
	"x25519mlkem768":     tls.X25519MLKEM768,
	"secp256r1mlkem768":  tls.SecP256r1MLKEM768,
	"secp384r1mlkem1024": tls.SecP384r1MLKEM1024,
}

// lookupAll resolves configured names and refuses the first one crypto/tls does not know // slithub: BR-ADMIN-08-004
func lookupAll[T comparable](names []string, table map[string]T, kind string) ([]T, error) { // slithub: BR-ADMIN-08-004
	values := make([]T, 0, len(names))
	for _, name := range names {
		value, ok := table[strings.TrimSpace(strings.ToLower(name))]
		if !ok {
			return nil, fmt.Errorf("unknown %s %q", kind, name) // slithub: BR-ADMIN-08-004
		}
		values = append(values, value)
	}
	return values, nil // slithub: BR-ADMIN-08-004
}

// cipherStringMap is derived from crypto/tls so that suites Go adds or removes are picked up automatically
var cipherStringMap = buildCipherStringMap()

func buildCipherStringMap() map[string]uint16 {
	ciphers := map[string]uint16{
		// aliases for the two suites Go later renamed with a _SHA256 suffix
		"ecdhe_rsa_with_chacha20_poly1305":   tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		"ecdhe_ecdsa_with_chacha20_poly1305": tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
	}
	for _, cipher := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		ciphers[strings.ToLower(strings.TrimPrefix(cipher.Name, "TLS_"))] = cipher.ID
	}
	return ciphers
}

// applyTLSSettings applies the configured [server] TLS options. Every option
// left unset keeps the crypto/tls default, which Go keeps current.
// A selection that cannot be served as written is refused (BR-ADMIN-08-004). // slithub: BR-ADMIN-08-004
func applyTLSSettings(tlsConfig *tls.Config) (*tls.Config, error) { // slithub: BR-ADMIN-08-004
	minVersion, err := toTLSVersion(setting.SSLMinimumVersion) // slithub: BR-ADMIN-08-004
	if err != nil {                                            // slithub: BR-ADMIN-08-004
		return nil, err // slithub: BR-ADMIN-08-004
	} // slithub: BR-ADMIN-08-004
	maxVersion, err := toTLSVersion(setting.SSLMaximumVersion) // slithub: BR-ADMIN-08-004
	if err != nil {                                            // slithub: BR-ADMIN-08-004
		return nil, err // slithub: BR-ADMIN-08-004
	} // slithub: BR-ADMIN-08-004
	effectiveMin := cmp.Or(minVersion, tls.VersionTLS12) // slithub: BR-ADMIN-08-004 Go's server default minimum
	if maxVersion != 0 && effectiveMin > maxVersion {    // slithub: BR-ADMIN-08-004
		return nil, errors.New("SSL_MIN_VERSION is above SSL_MAX_VERSION") // slithub: BR-ADMIN-08-004
	} // slithub: BR-ADMIN-08-004
	tlsConfig.MinVersion, tlsConfig.MaxVersion = minVersion, maxVersion // slithub: BR-ADMIN-08-004

	curves, err := lookupAll(setting.SSLCurvePreferences, curveStringMap, "curve") // slithub: BR-ADMIN-08-004
	if err != nil {                                                                // slithub: BR-ADMIN-08-004
		return nil, err // slithub: BR-ADMIN-08-004
	} // slithub: BR-ADMIN-08-004
	if len(curves) > 0 { // slithub: BR-ADMIN-08-004
		tlsConfig.CurvePreferences = curves
	}
	ciphers, err := lookupAll(setting.SSLCipherSuites, cipherStringMap, "cipher suite") // slithub: BR-ADMIN-08-004
	if err != nil {                                                                     // slithub: BR-ADMIN-08-004
		return nil, err // slithub: BR-ADMIN-08-004
	} // slithub: BR-ADMIN-08-004
	http2 := maxVersion == 0 || maxVersion >= tls.VersionTLS12 // slithub: BR-ADMIN-08-004
	if len(ciphers) > 0 {                                      // slithub: BR-ADMIN-08-004
		tlsConfig.CipherSuites = ciphers
		if err := checkCipherSuites(ciphers, maxVersion); err != nil { // slithub: BR-ADMIN-08-004
			return nil, err // slithub: BR-ADMIN-08-004
		} // slithub: BR-ADMIN-08-004
		if effectiveMin <= tls.VersionTLS12 && slices.ContainsFunc(ciphers, forbiddenForHTTP2) { // slithub: BR-ADMIN-08-004
			http2 = false // slithub: BR-ADMIN-08-004
		} // slithub: BR-ADMIN-08-004
	}
	// the listener is already TLS wrapped when it reaches http.Server, so it never sets ALPN for us // slithub: BR-ADMIN-08-004
	if http2 { // slithub: BR-ADMIN-08-004
		tlsConfig.NextProtos = append(tlsConfig.NextProtos, "h2") // slithub: BR-ADMIN-08-004
	} // slithub: BR-ADMIN-08-004
	tlsConfig.NextProtos = append(tlsConfig.NextProtos, "http/1.1") // slithub: BR-ADMIN-08-004
	return tlsConfig, nil                                           // slithub: BR-ADMIN-08-004
} // slithub: BR-ADMIN-08-004

// checkCipherSuites refuses a selection TLS 1.3 would not honour: crypto/tls ignores CipherSuites there. // slithub: BR-ADMIN-08-004
func checkCipherSuites(ciphers []uint16, maxVersion uint16) error { // slithub: BR-ADMIN-08-004
	tls13 := []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256} // slithub: BR-ADMIN-08-004
	named := 0                                                                                                  // slithub: BR-ADMIN-08-004
	for _, id := range tls13 {                                                                                  // slithub: BR-ADMIN-08-004
		if slices.Contains(ciphers, id) { // slithub: BR-ADMIN-08-004
			named++ // slithub: BR-ADMIN-08-004
		} // slithub: BR-ADMIN-08-004
	} // slithub: BR-ADMIN-08-004
	if maxVersion == 0 || maxVersion >= tls.VersionTLS13 { // slithub: BR-ADMIN-08-004
		if named != len(tls13) { // slithub: BR-ADMIN-08-004
			return errors.New("TLS 1.3 always offers aes_128_gcm_sha256, aes_256_gcm_sha384 and chacha20_poly1305_sha256: name all three in SSL_CIPHER_SUITES or set SSL_MAX_VERSION = tlsv1.2") // slithub: BR-ADMIN-08-004
		} // slithub: BR-ADMIN-08-004
		return nil // slithub: BR-ADMIN-08-004
	} // slithub: BR-ADMIN-08-004
	if !slices.ContainsFunc(ciphers, func(id uint16) bool { return !slices.Contains(tls13, id) }) { // slithub: BR-ADMIN-08-004
		return errors.New("SSL_CIPHER_SUITES names no suite for the permitted versions") // slithub: BR-ADMIN-08-004
	} // slithub: BR-ADMIN-08-004
	return nil // slithub: BR-ADMIN-08-004
} // slithub: BR-ADMIN-08-004

// forbiddenForHTTP2 names the TLS 1.2 suites after whose handshake Go's HTTP/2 server closes the connection // slithub: BR-ADMIN-08-004
func forbiddenForHTTP2(id uint16) bool { // slithub: BR-ADMIN-08-004
	name := tls.CipherSuiteName(id)                                                // slithub: BR-ADMIN-08-004
	if strings.HasPrefix(name, "TLS_AES_") || strings.HasPrefix(name, "TLS_CHA") { // slithub: BR-ADMIN-08-004 TLS 1.3
		return false // slithub: BR-ADMIN-08-004
	} // slithub: BR-ADMIN-08-004
	return !strings.HasPrefix(name, "TLS_ECDHE_") || (!strings.Contains(name, "_GCM_") && !strings.Contains(name, "_CHACHA20_POLY1305")) // slithub: BR-ADMIN-08-004
}

// runHTTPS listens on the provided network address and then calls
// Serve to handle requests on incoming TLS connections.
//
// Filenames containing a certificate and matching private key for the server must
// be provided. If the certificate is signed by a certificate authority, the
// certFile should be the concatenation of the server's certificate followed by the
// CA's certificate.
func runHTTPS(network, listenAddr, name, certFile, keyFile string, m http.Handler, useProxyProtocol, proxyProtocolTLSBridging bool) error {
	tlsConfig, err := applyTLSSettings(&tls.Config{}) // slithub: BR-ADMIN-08-004
	if err != nil {                                   // slithub: BR-ADMIN-08-004
		return err // slithub: BR-ADMIN-08-004
	} // slithub: BR-ADMIN-08-004
	if err := slithub_tlscert.Serve(tlsConfig, certFile, keyFile); err != nil { // slithub: BR-ADMIN-08-001
		log.Error("Failed to use https cert file %s and key file %s for %s:%s: %v", certFile, keyFile, network, listenAddr, err) // slithub: BR-ADMIN-08-001
		return err                                                                                                               // slithub: BR-ADMIN-08-001
	} // slithub: BR-ADMIN-08-001

	return graceful.HTTPListenAndServeTLSConfig(network, listenAddr, name, tlsConfig, m, useProxyProtocol, proxyProtocolTLSBridging)
}

func runHTTPSWithTLSConfig(network, listenAddr, name string, tlsConfig *tls.Config, m http.Handler, useProxyProtocol, proxyProtocolTLSBridging bool) error {
	return graceful.HTTPListenAndServeTLSConfig(network, listenAddr, name, tlsConfig, m, useProxyProtocol, proxyProtocolTLSBridging)
}
