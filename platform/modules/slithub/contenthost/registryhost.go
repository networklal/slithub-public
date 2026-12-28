// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package contenthost

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
)

// The package and container registries have their own host registry.<DOMAIN> while the switch is on (contract S50b).

func registryName() string {
	return "registry." + strings.ToLower(setting.AppDomain)
}

// RegistryHost is the registry host, "" when registry.<DOMAIN> is not a valid host name or is the content host.
func RegistryHost() string {
	if h := registryName(); validHost(h) && h != configuredHost() {
		return h
	}
	return ""
}

// RegistryBase is AppURL with the host replaced by the registry host, nil without one. Never built from a request.
func RegistryBase() *url.URL {
	return baseOf(RegistryHost())
}

// RegistryActive reports whether the registries are served from the registry host.
func RegistryActive() bool {
	return On() && RegistryHost() != ""
}

// IsRegistryHost reports whether r came in for the registry host while it is active.
func IsRegistryHost(r *http.Request) bool {
	return RegistryActive() && requestHostIs(r, RegistryHost())
}

// IsRegistryPath reports whether the routed path belongs to a package or container registry.
func IsRegistryPath(routePath string) bool {
	for _, root := range []string{"/v2", "/api/packages"} {
		if rest, ok := strings.CutPrefix(routePath, root); ok && (rest == "" || rest[0] == '/') {
			return true
		}
	}
	return false
}

// RegistryURL is the application address a registry gives to its clients: the registry one while active, else app.
func RegistryURL(app string) string {
	if base := RegistryBase(); base != nil && On() {
		return base.String()
	}
	return app
}

// RegistryOrigin is RegistryURL for scheme and host only: /v2 lives at the root of the site.
func RegistryOrigin(origin string) string {
	if base := RegistryBase(); base != nil && On() {
		return base.Scheme + "://" + base.Host
	}
	return origin
}

// RegistryLink is RegistryURL for templates, without the trailing slash.
func RegistryLink(app template.URL) template.URL {
	if base := RegistryBase(); base != nil && On() {
		return template.URL(strings.TrimSuffix(base.String(), "/"))
	}
	return app
}

// RegistryState is the address the registries give now and the change time of the switch, 0 without a stored value.
// The time is read first: a change between the two reads causes one more run and never a missed one.
func RegistryState() (address string, switchAt int64) {
	if row := registry.Resolve(registry.KeySecuritySubdomainIsolation, registry.Scope{Kind: registry.ScopeInstance}).Row; row != nil {
		switchAt = row.UpdatedUnix
	}
	return RegistryURL(setting.AppURL), switchAt
}
