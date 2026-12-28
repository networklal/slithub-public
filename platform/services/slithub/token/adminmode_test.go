// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package token

import (
	"errors"
	"testing"

	auth_model "gitea.dev/models/auth"
	slithub_adminmode_model "gitea.dev/models/slithub/adminmode"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRotateRefusesAdminScopeWhenLocked: a locked administrator (the copy without IsAdmin) cannot regenerate an
// admin-scoped token (contract S36 4.9, D10).
func TestRotateRefusesAdminScopeWhenLocked(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	tok := &auth_model.AccessToken{UID: 1, Name: "adm", Scope: "write:admin"}
	require.NoError(t, auth_model.NewAccessToken(ctx, tok))
	require.NoError(t, slithub_adminmode_model.SetModeRow(ctx, 1, true))
	t.Cleanup(func() { _ = slithub_adminmode_model.SetModeRow(ctx, 1, false) })
	lockedCopy := *loadUser(t, 1)
	lockedCopy.IsAdmin = false
	_, err := Rotate(ctx, &lockedCopy, 1, tok.ID)
	assert.True(t, errors.Is(err, util.ErrPermissionDenied))
	assert.ErrorContains(t, err, "token: rule admin_mode")
	unittest.AssertExistsAndLoadBean(t, &auth_model.AccessToken{ID: tok.ID, TokenLastEight: tok.TokenLastEight})
	_, err = Rotate(ctx, loadUser(t, 1), 1, tok.ID)
	require.NoError(t, err, "unlocked administrator")
}
