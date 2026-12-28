// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth // slithub: BR-IAM-03-020

import (
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/oauth2_provider"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestManagedTokenRefusedAsBasicPassword: with token_policy.managed_users on, a managed user's personal access token
// and OAuth2 grant token are refused on the Basic token path as on the bearer path (contract X12a 4.3, D-96).
func TestManagedTokenRefusedAsBasicPassword(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	prev := registry.Resolve(registry.KeyTokenPolicyManagedUsers, registry.Scope{Kind: registry.ScopeInstance}).Current
	t.Cleanup(func() { // A-88: restore the instance row this test overwrites
		if prev != nil {
			registry.Replace([]registry.Value{*prev})
		} else {
			registry.Replace(nil)
		}
	})
	t.Cleanup(test.MockVariableValue(&setting.OAuth2.Enabled, true))
	keyBytes := make([]byte, 32)
	_, err := rand.Read(keyBytes)
	require.NoError(t, err)
	key, err := oauth2_provider.CreateJWTSigningKey("HS256", keyBytes)
	require.NoError(t, err)
	t.Cleanup(test.MockVariableValue(&oauth2_provider.DefaultSigningKey, key))

	const uid = 2
	require.NoError(t, slithub_scim_model.Insert(ctx, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindUser, LocalID: uid, ExternalID: "x12a-managed", UserName: "user2"}))
	pat := &auth_model.AccessToken{UID: uid, Name: "x12a-managed", Scope: auth_model.AccessTokenScopeReadUser}
	require.NoError(t, auth_model.NewAccessToken(ctx, pat))
	grant := &auth_model.OAuth2Grant{UserID: uid, ApplicationID: 1, Counter: 1}
	require.NoError(t, db.Insert(ctx, grant))
	resp, aErr := oauth2_provider.NewAccessTokenResponse(ctx, grant, key, key)
	require.Nil(t, aErr)

	basic := func(tok string) (int64, error) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/user", nil)
		u, err := (&Basic{}).VerifyAuthToken(req, httptest.NewRecorder(), reqctx.ContextData{}, nil, tok)
		if u == nil {
			return 0, err
		}
		return u.ID, err
	}
	bearer := func(tok string) (int64, error) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/user", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		u, err := (&OAuth2{}).Verify(req, httptest.NewRecorder(), reqctx.ContextData{}, nil)
		if u == nil {
			return 0, err
		}
		return u.ID, err
	}
	check := func(on bool) {
		registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyTokenPolicyManagedUsers, Value: on}})
		for name, call := range map[string]func() (int64, error){
			"pat basic":   func() (int64, error) { return basic(pat.Token) },
			"grant basic": func() (int64, error) { return basic(resp.AccessToken) },
			"pat bearer":  func() (int64, error) { return bearer(pat.Token) },
		} {
			id, err := call()
			if on {
				assert.Zero(t, id, name)
				require.Error(t, err, name)
				assert.Contains(t, err.Error(), "managed_users", name)
			} else {
				require.NoError(t, err, name)
				assert.EqualValues(t, uid, id, name)
			}
		}
	}
	check(true)
	check(false)

	// X13 4.20: the Basic path refuses before it writes the token's last use
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyTokenPolicyManagedUsers, Value: true}})
	_, err = db.GetEngine(ctx).Exec("UPDATE access_token SET updated_unix = 1 WHERE id = ?", pat.ID)
	require.NoError(t, err)
	_, err = basic(pat.Token)
	require.Error(t, err)
	var updated int64
	_, err = db.GetEngine(ctx).Table("access_token").Where("id = ?", pat.ID).Cols("updated_unix").Get(&updated)
	require.NoError(t, err)
	assert.EqualValues(t, 1, updated, "a refused token's last use is not written")
}

// TestManagedTokenRefusedAsBearer: BR-IAM-03-020 the OAuth2 Verify hook refuses a managed user's bearer token; no
// store write before the refusal (contract X16 4.3, X15-15).
func TestManagedTokenRefusedAsBearer(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	prev := registry.Resolve(registry.KeyTokenPolicyManagedUsers, registry.Scope{Kind: registry.ScopeInstance}).Current
	t.Cleanup(func() { // A-88: restore the instance row this test overwrites
		if prev != nil {
			registry.Replace([]registry.Value{*prev})
		} else {
			registry.Replace(nil)
		}
	})
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyTokenPolicyManagedUsers, Value: true}})

	const uid = 2
	require.NoError(t, slithub_scim_model.Insert(ctx, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindUser, LocalID: uid, ExternalID: "x16-managed", UserName: "user2"}))
	pat := &auth_model.AccessToken{UID: uid, Name: "x16-managed", Scope: auth_model.AccessTokenScopeReadUser}
	require.NoError(t, auth_model.NewAccessToken(ctx, pat))
	_, err := db.GetEngine(ctx).Exec("UPDATE access_token SET updated_unix = 1 WHERE id = ?", pat.ID)
	require.NoError(t, err)

	for _, scheme := range []string{"Bearer ", "token "} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/user", nil)
		req.Header.Set("Authorization", scheme+pat.Token)
		data := reqctx.ContextData{}
		u, err := (&OAuth2{}).Verify(req, httptest.NewRecorder(), data, nil)
		assert.Nil(t, u, scheme)
		require.Error(t, err, scheme)
		assert.Contains(t, err.Error(), "token: rule managed_users: access tokens of users managed by", scheme)
		assert.NotContains(t, data, "ApiTokenScope", scheme)
		assert.NotContains(t, data, middleware.ContextDataKeyAuthCredential, scheme)

		var updated int64
		_, err = db.GetEngine(ctx).Table("access_token").Where("id = ?", pat.ID).Cols("updated_unix").Get(&updated)
		require.NoError(t, err)
		assert.EqualValues(t, 1, updated, "%s: a refused token's last use is not written", scheme)
	}
}
