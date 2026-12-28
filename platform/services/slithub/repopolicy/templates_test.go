// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repopolicy

import (
	"testing"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckBuiltinTemplates(t *testing.T) {
	t.Cleanup(func() { registry.Replace(nil) })
	org := &user_model.User{ID: 3, Name: "org3", Type: user_model.UserTypeOrganization}
	check := func(g, l, labels string) error { return CheckBuiltinTemplates(t.Context(), org, g, l, labels) }
	registry.Replace(nil)
	require.NoError(t, check("Go", "MIT", "Default"), "on by default")

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyReposBuiltinTemplates, Value: false}})
	for _, f := range [][3]string{{"Go", "", ""}, {"", "MIT", ""}, {"", "", "Default"}} {
		err := check(f[0], f[1], f[2])
		require.ErrorIs(t, err, util.ErrUnprocessableContent)
		assert.EqualError(t, err, "templates: rule repos.builtin_templates: built-in templates are turned off for org3")
	}
	assert.NoError(t, check("", "", ""), "a README alone is no built-in template")
}
