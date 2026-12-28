// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role_test

import (
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/services/auth/source/ldap"
	"gitea.dev/services/slithub/role"
)

func TestDirGroupOwnSourceOnly(t *testing.T) {
	role.CheckDirGroupOwnSourceOnly(t, &auth_model.Source{Type: auth_model.LDAP, Name: "ldap-inst", IsActive: true, Cfg: &ldap.Source{Name: "ldap-inst"}})
}
