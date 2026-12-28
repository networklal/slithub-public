// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credential

import (
	"errors"
	"testing"

	auth_model "gitea.dev/models/auth"
	slithub_adminmode_model "gitea.dev/models/slithub/adminmode"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewAccessTokenRefusesAdminScopeWhenLocked: contract S36 4.9, D10.
func TestNewAccessTokenRefusesAdminScopeWhenLocked(t *testing.T) {
	prepare(t)
	set(t, registry.KeyTokenExpiryRequired, false)
	ctx := t.Context()
	require.NoError(t, slithub_adminmode_model.SetModeRow(ctx, 1, true))
	t.Cleanup(func() { _ = slithub_adminmode_model.SetModeRow(ctx, 1, false) })
	lockedCopy := *load(t, 1)
	lockedCopy.IsAdmin = false
	err := NewAccessToken(ctx, &lockedCopy, &auth_model.AccessToken{UID: 1, Name: "am1", Scope: "write:admin"}, nil, "")
	assert.True(t, errors.Is(err, util.ErrPermissionDenied))
	unittest.AssertNotExistsBean(t, &auth_model.AccessToken{UID: 1, Name: "am1"})
	require.NoError(t, NewAccessToken(ctx, &lockedCopy, &auth_model.AccessToken{UID: 1, Name: "am2", Scope: "write:user"}, nil, ""))
	require.NoError(t, NewAccessToken(ctx, load(t, 1), &auth_model.AccessToken{UID: 1, Name: "am3", Scope: "write:admin"}, nil, ""))
}
