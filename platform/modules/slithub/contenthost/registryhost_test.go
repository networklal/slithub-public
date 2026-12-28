// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package contenthost

import (
	"strings"
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
)

func TestRegistryHostUnderWildcard(t *testing.T) {
	configure(t, true, hostINI)
	assert.Equal(t, "registry.example.test", RegistryHost())
	assert.True(t, RegistryActive())
	t.Run("clash", func(t *testing.T) {
		configure(t, true, "[server]\nSLITHUB_CONTENT_HOST = Registry.example.test\n")
		assert.Empty(t, RegistryHost())
		assert.Nil(t, RegistryBase())
		assert.False(t, RegistryActive())
	})
	t.Run("invalid domain", func(t *testing.T) {
		t.Cleanup(test.MockVariableValue(&setting.AppDomain, "bad_domain"))
		assert.Empty(t, RegistryHost())
	})
}

func TestRegistryURLOffKeepsArgument(t *testing.T) {
	configure(t, false, hostINI)
	assert.Equal(t, "http://req:3000/", RegistryURL("http://req:3000/"))
	assert.Equal(t, "http://req:3000", RegistryOrigin("http://req:3000"))
	assert.EqualValues(t, "http://req:3000", RegistryLink("http://req:3000"))
}

func TestRegistryURLIgnoresRequestHost(t *testing.T) {
	configure(t, true, hostINI)
	assert.Equal(t, "https://registry.example.test:8443/", RegistryURL("http://evil.example/"))
	assert.Equal(t, "https://registry.example.test:8443", RegistryOrigin("http://evil.example"))
	assert.EqualValues(t, "https://registry.example.test:8443", RegistryLink("http://evil.example"))
}

func TestRegistryURLKeepsSubPathAndOriginDropsIt(t *testing.T) {
	configure(t, true, hostINI)
	t.Cleanup(test.MockVariableValue(&setting.AppURL, "https://example.test/git/"))
	assert.Equal(t, "https://registry.example.test/git/", RegistryURL(setting.AppURL))
	assert.Equal(t, "https://registry.example.test", RegistryOrigin("https://example.test"))
	assert.EqualValues(t, "https://registry.example.test/git", RegistryLink("https://example.test/git"))
}

func TestRegistryStateChangeTime(t *testing.T) {
	configure(t, true, hostINI)
	registry.Replace(nil)
	address, at := RegistryState()
	assert.Equal(t, setting.AppURL, address)
	assert.Zero(t, at)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySecuritySubdomainIsolation, Value: true, UpdatedUnix: 42}})
	address, at = RegistryState()
	assert.Equal(t, "https://registry.example.test:8443/", address)
	assert.EqualValues(t, 42, at)
}

func TestIsRegistryPath(t *testing.T) {
	for _, p := range []string{"/v2", "/v2/", "/v2/token", "/api/packages", "/api/packages/o/npm/p"} {
		assert.True(t, IsRegistryPath(p), p)
	}
	for _, p := range []string{"", "/", "/v2x", "/api/packagesx", "/o/v2/x", "/api/v1/packages", "/o/-/packages"} {
		assert.False(t, IsRegistryPath(p), p)
	}
}

func TestCheckRefusesContentHostOnRegistryName(t *testing.T) {
	configure(t, false, "[server]\nSLITHUB_CONTENT_HOST = registry.example.test\n")
	assert.ErrorContains(t, Check(), "the content host registry.example.test is the name of the registry host; choose another name")
}

func TestCheckRefusesInvalidRegistryHost(t *testing.T) {
	// 61+61+61+59 letters and 3 dots are 245 bytes: "c." fits in 253, "registry." does not
	domain := strings.Repeat(strings.Repeat("a", 61)+".", 3) + strings.Repeat("a", 59)
	configure(t, false, "[server]\nSLITHUB_CONTENT_HOST = c."+domain+"\n")
	t.Cleanup(test.MockVariableValue(&setting.AppDomain, domain))
	assert.True(t, validHost("c."+domain))
	err := Check()
	assert.ErrorContains(t, err, "the registry host registry."+domain+" is not a valid host name")
	assert.NotContains(t, err.Error(), "is not a subdomain")
}
