// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"testing"

	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
)

// TestSetManyAsRefusesOrgOwnerAdminOnlyAtInstance: an organisation owner who is not an administrator cannot set an
// administrator-only key at instance scope either; nothing is written and nothing recorded (contract X8b 4.17 part K).
func TestSetManyAsRefusesOrgOwnerAdminOnlyAtInstance(t *testing.T) {
	prepare(t)
	owner := user(t, 2) // owner of organisation 3, not an administrator
	err := SetManyAs(t.Context(), owner, ScopeInstance(), map[string]any{registry.KeyRepoMaxCreation: float64(1)}, nil)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.EqualValues(t, 0, rows(t))
	assert.Empty(t, events(t, ActionSet))
}
