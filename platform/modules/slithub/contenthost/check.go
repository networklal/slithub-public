// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package contenthost

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"gitea.dev/modules/setting"
)

// certificateFault reads the configured certificate and names what is wrong with it, "" when nothing. The private
// key is never read.
func certificateFault() string {
	file := serverKey("SLITHUB_ISOLATION_CERT_FILE")
	if file == "" {
		return "no wildcard certificate: SLITHUB_ISOLATION_CERT_FILE is not set"
	}
	rest, err := os.ReadFile(file)
	if err != nil {
		return "no wildcard certificate: the certificate file cannot be read"
	}
	var block *pem.Block
	for {
		if block, rest = pem.Decode(rest); block == nil || block.Type == "CERTIFICATE" {
			break
		}
	}
	if block == nil {
		return "no wildcard certificate: the file holds no certificate"
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "no wildcard certificate: the file holds no certificate"
	}
	if !cert.NotAfter.After(time.Now()) {
		return "the certificate has expired"
	}
	if !slices.ContainsFunc(cert.DNSNames, func(n string) bool { return strings.EqualFold(n, "*."+setting.AppDomain) }) {
		return "the certificate does not hold the wildcard name *." + setting.AppDomain
	}
	return ""
}

// Check is the save check of the switch (D2, D3, D15): every failed condition, or nil. It reads a file and the clock,
// so it runs on writes only.
func Check() error {
	var faults []string
	if f := certificateFault(); f != "" {
		faults = append(faults, f)
	}
	// an IP address has no subdomains (BR-ADMIN-08-011 Rule 1)
	instance := strings.TrimSuffix(setting.AppDomain, ".")
	_, addrErr := netip.ParseAddr(instance)
	_, numErr := strconv.ParseUint(instance[strings.LastIndexByte(instance, '.')+1:], 0, 64) // short forms such as 127.1
	if addrErr == nil || numErr == nil {
		faults = append(faults, fmt.Sprintf("the instance host %s is an IP address; subdomain isolation needs a domain name", setting.AppDomain))
	}
	host := configuredHost()
	switch name := registryName(); {
	case !validHost(name):
		faults = append(faults, fmt.Sprintf("the registry host %s is not a valid host name", name))
	case host == name:
		faults = append(faults, fmt.Sprintf("the content host %s is the name of the registry host; choose another name", host))
	}
	switch {
	case host == "":
		faults = append(faults, "no content host: SLITHUB_CONTENT_HOST is not set")
	case !validHost(host):
		faults = append(faults, fmt.Sprintf("the content host %s is not a subdomain of %s", host, setting.AppDomain))
	}
	domain := strings.ToLower(strings.TrimPrefix(setting.SessionConfig.Domain, "."))
	if host != "" && domain != "" && (host == domain || strings.HasSuffix(host, "."+domain)) {
		faults = append(faults, fmt.Sprintf("the session cookie domain %s covers the content host %s", setting.SessionConfig.Domain, host))
	}
	if setting.SecretKey == "" {
		faults = append(faults, "SECRET_KEY is empty")
	}
	if len(faults) == 0 {
		return nil
	}
	return errors.New("rule subdomain_isolation: " + strings.Join(faults, "; "))
}
