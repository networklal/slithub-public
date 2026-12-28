// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/perm"
	slithub_deploytoken_model "gitea.dev/models/slithub/deploytoken"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/reqctx"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDeployTokenVerifyRefusesExpiredAndWrongUser covers Git over HTTP and LFS requests (one method serves both,
// routers/web/web.go): an expired token and a wrong custom username are refused, the username case-sensitively.
func TestDeployTokenVerifyRefusesExpiredAndWrongUser(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	add := func(name string, side *slithub_deploytoken_model.Side) string {
		key, err := deploykey_model.AddDeployKeyToken(ctx, 1, name, perm.AccessModeRead)
		require.NoError(t, err)
		side.KeyID = key.ID
		require.NoError(t, slithub_deploytoken_model.Insert(ctx, side))
		return key.Token
	}
	expired := add("expired", &slithub_deploytoken_model.Side{ExpiresUnix: time.Now().Unix() - 1})
	named := add("named", &slithub_deploytoken_model.Side{Username: "u1"})
	plain := add("plain", &slithub_deploytoken_model.Side{})

	for _, path := range []string{"/user2/repo1.git/info/refs?service=git-upload-pack", "/user2/repo1.git/info/lfs/objects/batch"} {
		verify := func(user, pass string) (bool, error) {
			req := httptest.NewRequest(http.MethodPost, path, nil)
			req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
			u, err := (&DeployToken{}).Verify(req, httptest.NewRecorder(), reqctx.ContextData{}, nil)
			return u != nil, err
		}
		ok, err := verify("deploy-token", expired)
		assert.False(t, ok, path)
		assert.Error(t, err, path)
		ok, err = verify("wrong", named)
		assert.False(t, ok, path)
		assert.Error(t, err, path)
		ok, err = verify("U1", named)
		assert.False(t, ok, path)
		assert.Error(t, err, path)
		ok, err = verify(named, "")
		assert.False(t, ok, "the token as username with a custom username: "+path)
		assert.Error(t, err, path)
		ok, err = verify("u1", named)
		assert.True(t, ok, path)
		assert.NoError(t, err, path)
		ok, err = verify("anyone", plain)
		assert.True(t, ok, path)
		assert.NoError(t, err, path)
	}
}
