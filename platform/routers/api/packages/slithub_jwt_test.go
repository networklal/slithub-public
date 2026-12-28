// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package packages // slithub: BR-IAM-06-029

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/services/packages"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestJWTRefusedAfterRevocation: BR-IAM-06-029 a registry JWT minted before a revocation of its user is refused by
// the packages Verify; one minted after it and another user's pass (contract X16 4.7, D-128).
func TestJWTRefusedAfterRevocation(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	now := time.Now().Unix()
	revoke := func(uid, cred, at int64) {
		require.NoError(t, db.Insert(ctx, &slithub_ssoenforce_model.Revocation{Kind: slithub_ssoenforce_model.KindToken, CredentialID: cred, UserID: uid, RevokedUnix: at}))
	}
	verify := func(uid int64) (*user_model.User, error) {
		u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: uid})
		tok, err := packages.CreateAuthorizationToken(u, auth_model.AccessTokenScopeReadPackage)
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		return (&Auth{}).Verify(req, httptest.NewRecorder(), reqctx.ContextData{}, nil)
	}

	revoke(2, 9601, now+5) // revoked after the mint
	u, err := verify(2)
	assert.Nil(t, u)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sso: rule sso_revoked")

	revoke(4, 9602, now-100) // minted after the revocation
	u, err = verify(4)
	require.NoError(t, err)
	assert.EqualValues(t, 4, u.ID)

	u, err = verify(5)
	require.NoError(t, err)
	assert.EqualValues(t, 5, u.ID, "another user")
}
