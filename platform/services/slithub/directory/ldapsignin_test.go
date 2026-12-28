// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package directory_test

import (
	"testing"

	"gitea.dev/models/auth"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/services/auth/source/ldap"
	"gitea.dev/services/slithub/directory"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLDAPSourceNames(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	defer setGlobal(t, true) // A-88: the registry value is restored
	newSource(t, auth.LDAP, "s35-ldap-b", &ldap.Source{Name: "s35-ldap-b"})
	newSource(t, auth.DLDAP, "s35-ldap-a", &ldap.Source{Name: "s35-ldap-a"})
	off := newSource(t, auth.LDAP, "s35-ldap-off", &ldap.Source{Name: "s35-ldap-off"})
	inactive := newSource(t, auth.LDAP, "s35-ldap-inactive", &ldap.Source{Name: "s35-ldap-inactive"})
	inactive.IsActive = false
	require.NoError(t, auth.UpdateSource(ctx, inactive))
	require.NoError(t, directory.SetSourceOptions(ctx, user_model.NewCliUser(), off.ID, optional.Some(false), optional.None[bool]()))

	names := directory.LDAPSourceNames(ctx)
	assert.Contains(t, names, "s35-ldap-a")
	assert.Contains(t, names, "s35-ldap-b")
	assert.Less(t, indexOf(names, "s35-ldap-a"), indexOf(names, "s35-ldap-b"), "sorted by name")
	assert.NotContains(t, names, "s35-ldap-off", "sign-in switch off")
	assert.NotContains(t, names, "s35-ldap-inactive", "inactive")

	setGlobal(t, false)
	assert.Empty(t, directory.LDAPSourceNames(ctx), "global switch off")
}

func indexOf(xs []string, x string) int {
	for i, v := range xs {
		if v == x {
			return i
		}
	}
	return -1
}
