// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth // slithub: BR-IAM-05-020

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	auth_model "gitea.dev/models/auth"
	deploykey_model "gitea.dev/models/deploykey"
	slithub_deploytoken_model "gitea.dev/models/slithub/deploytoken"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/reqctx"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDeployTokenRegistryMethodNeedsRegistryScope: contract S43b section 2, registry kind: with a kind the method
// refuses a token without a scope of that registry and sets the package token scope; the empty kind (Git, LFS) is
// unchanged.
func TestDeployTokenRegistryMethodNeedsRegistryScope(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	add := func(name string, scopes []string) string {
		mode, stored, err := slithub_deploytoken_model.ParseScopes(scopes)
		require.NoError(t, err)
		key, err := deploykey_model.AddDeployKeyToken(ctx, 1, name, mode)
		require.NoError(t, err)
		require.NoError(t, slithub_deploytoken_model.Insert(ctx, &slithub_deploytoken_model.Side{KeyID: key.ID, Scopes: stored}))
		return key.Token
	}
	code := add("code", []string{"read_repository"})
	pkg := add("pkg", []string{"write_package_registry"})
	ctr := add("ctr", []string{"read_container_registry"})
	verify := func(kind slithub_deploytoken_model.Kind, token string) (bool, reqctx.ContextData, error) {
		req := httptest.NewRequest(http.MethodGet, "/api/packages/user2/generic/p/1/f", nil)
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("deploy-token:"+token)))
		data := reqctx.ContextData{}
		u, err := (&DeployToken{SlithubKind: kind}).Verify(req, httptest.NewRecorder(), data, nil)
		return u != nil, data, err
	}
	ok, _, err := verify(slithub_deploytoken_model.KindPackage, code)
	assert.False(t, ok)
	assert.ErrorContains(t, err, "no scope for this registry")
	ok, _, err = verify(slithub_deploytoken_model.KindContainer, pkg)
	assert.False(t, ok)
	require.Error(t, err)
	ok, data, err := verify(slithub_deploytoken_model.KindPackage, pkg)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, auth_model.AccessTokenScope(auth_model.AccessTokenScopeWritePackage), data["ApiTokenScope"])
	ok, data, err = verify(slithub_deploytoken_model.KindContainer, ctr)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, auth_model.AccessTokenScope(auth_model.AccessTokenScopeReadPackage), data["ApiTokenScope"])
	// Git and LFS: no kind, no scope check and no token scope
	ok, data, err = verify("", code)
	require.NoError(t, err)
	assert.True(t, ok)
	_, has := data["ApiTokenScope"]
	assert.False(t, has)
}
