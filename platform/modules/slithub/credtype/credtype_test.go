// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credtype

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCataloguePrefixesUnique(t *testing.T) {
	seen := map[string]string{}
	keys := map[string]bool{}
	for _, e := range Catalogue {
		assert.False(t, keys[e.Key], "key %s twice", e.Key)
		keys[e.Key] = true
		if e.Prefix == "" {
			continue
		}
		assert.Empty(t, seen[e.Prefix], "prefix %s of %s also used by %s", e.Prefix, e.Key, seen[e.Prefix])
		seen[e.Prefix] = e.Key
	}
}

func TestCatalogueKeys(t *testing.T) {
	assert.Equal(t, "project", KeyProject)
	assert.Equal(t, "group", KeyGroup)
	assert.Equal(t, "installation", KeyInstallation)
	for _, e := range Catalogue {
		assert.NotEmpty(t, e.Owner, e.Key)
		if e.Issued && e.Format == FormatOpaque {
			assert.Regexp(t, `^[a-z][a-z0-9]{1,5}$`, e.Prefix, e.Key)
			assert.NotEmpty(t, e.Uses, e.Key)
			assert.NotEmpty(t, e.Expiry, e.Key)
			assert.NotEmpty(t, e.Label, e.Key)
		}
		if e.Format == FormatJWT || e.Format == FormatSigned || !e.Issued {
			assert.Empty(t, e.Prefix, e.Key)
		}
	}
	for _, k := range []string{"impersonation", "trigger", "feed", "agent", "workspace", "feature_flag", "app_user_to_server"} {
		e, ok := Get(k)
		assert.True(t, ok, k)
		assert.False(t, e.Issued, k)
	}
	assert.Equal(t, "slpat_", TokenPrefix(""))
	assert.Equal(t, "slpat_", TokenPrefix("fine_grained"))
	assert.Equal(t, "slprt_", TokenPrefix(KeyProject))
	assert.Equal(t, "abc", TrimPrefix(KeyJob, "sljob_abc"))
	assert.Equal(t, "abc", TrimPrefix(KeyJob, "abc"))
	e, ok := ForValue("slrrt_x")
	assert.True(t, ok)
	assert.Equal(t, KeyRunnerRegistration, e.Key)
}

func TestValueRegexp(t *testing.T) {
	v := strings.Repeat("a1", 20)
	for _, e := range Issued() {
		assert.True(t, ValueRegexp().MatchString("x "+e.Prefix+"_"+v), e.Key)
	}
	assert.False(t, ValueRegexp().MatchString(v))
	assert.False(t, ValueRegexp().MatchString("slpat_short"))
	assert.False(t, ValueRegexp().MatchString("xslpat_"+v))
}
