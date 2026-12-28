// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package oauthapp checks the configured OAuth application of an import host (contract W18-MIG01b 4.1).
package oauthapp // slithub: BR-MIG-01-007

import (
	"net/url"
	"strings"
)

// Address returns scheme://host[:port] of the application's host, "https://github.com" when raw is empty. It is "" while
// OAuth is off; problem then names the faulty key, never a value, and stays "" when nothing is configured.
func Address(id, secret, raw string) (address, problem string) {
	if id == "" && secret == "" {
		return "", ""
	}
	if id == "" || secret == "" {
		return "", "SLITHUB_GITHUB_OAUTH_CLIENT_ID and SLITHUB_GITHUB_OAUTH_CLIENT_SECRET must both be set"
	}
	if raw == "" {
		raw = "https://github.com"
	}
	u, err := url.Parse(strings.TrimSuffix(raw, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil {
		return "", "SLITHUB_GITHUB_OAUTH_URL must be http(s)://host[:port]"
	}
	return u.Scheme + "://" + u.Host, ""
}
