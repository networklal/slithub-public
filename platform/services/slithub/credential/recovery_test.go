// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credential

import (
	"testing"
	"time"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_recovery_model "gitea.dev/models/slithub/recovery"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSetupAccountHoldsNoCredential: tokens, restricted tokens and SSH keys are refused for the setup account
// (contract S46 4.4, BR-IAM-03-023 Rule 6).
func TestSetupAccountHoldsNoCredential(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Where("1=1").Delete(new(slithub_recovery_model.Setup))
	require.NoError(t, err)
	require.NoError(t, slithub_recovery_model.InsertSetup(ctx, &slithub_recovery_model.Setup{Shortcode: "acme", UserID: 2}))
	t.Cleanup(func() { _, _ = db.GetEngine(ctx).Where("1=1").Delete(new(slithub_recovery_model.Setup)) })
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	exp := time.Now().Add(24 * time.Hour)

	err = NewAccessToken(ctx, admin, &auth_model.AccessToken{UID: 2, Name: "s46"}, &exp, "")
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	err = NewRestrictedAccessToken(ctx, admin, &auth_model.AccessToken{UID: 2, Name: "s46r"}, &exp, "", &tokenscope.Restriction{})
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	_, err = AddPublicKey(ctx, admin, 2, "s46", "ssh-ed25519 AAAA", &exp)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	unittest.AssertNotExistsBean(t, &auth_model.AccessToken{UID: 2, Name: "s46"})
}
