// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"strings"
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckBranchName(t *testing.T) {
	for name, want := range map[string]string{
		"":                       "rule required",
		strings.Repeat("b", 101): "rule max",
		"a b":                    "must not contain spaces",
		"x..y":                   "ref name format",
		"refs/heads/x":           "must not begin with refs/",
		strings.Repeat("a", 40):  "looks like an object ID",
	} {
		assert.ErrorContains(t, CheckBranchName(name), want, name)
	}
	for _, name := range []string{"main", "feature/x", strings.Repeat("b", 100)} {
		assert.NoError(t, CheckBranchName(name), name)
	}
}

func TestDefaultBranchEntry(t *testing.T) {
	defer test.MockVariableValue(&setting.Repository.DefaultBranch, "trunk")()
	e, ok := Lookup(KeyRepoDefaultBranch)
	require.True(t, ok)
	assert.Equal(t, "trunk", e.Default())
	assert.Equal(t, "[repository] DEFAULT_BRANCH", e.IniKey)
	assert.Equal(t, []ScopeKind{ScopeInstance, ScopeOrg}, e.Scopes)
	assert.True(t, e.CanLockAt(ScopeInstance))
	assert.False(t, e.CanLockAt(ScopeOrg))

}
