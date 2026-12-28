// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package tokenscope

import (
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestManagedSwitch (contract S33 section 4): any bool key, the managing level's own row only, no cascade.
func TestManagedSwitch(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (id, type, name, is_active, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, ?, 0, 0)", 903, auth.SAML, "saml-s33", true, `{"OrgID":3}`)
	require.NoError(t, err)
	orgUser := &user_model.User{ID: 960, LoginType: auth.SAML, LoginSource: 903}
	key := registry.KeyIdPOnlyPassword
	registry.Replace([]registry.Value{val(registry.ScopeOrg, 3, key, true)})
	on, by, err := ManagedSwitch(ctx, orgUser, key)
	require.NoError(t, err)
	assert.True(t, on)
	assert.Equal(t, "org3", by)
	on, _, _ = ManagedSwitch(ctx, orgUser, registry.KeyIdPOnlySSHKeys)
	assert.False(t, on, "each method is its own switch")
	registry.Replace([]registry.Value{val(registry.ScopeInstance, 0, key, true)})
	on, _, _ = ManagedSwitch(ctx, orgUser, key)
	assert.False(t, on, "no cascade from the instance row")
	on, _, _ = ManagedSwitch(ctx, user(t, 2), key)
	assert.False(t, on, "a local user")
}
