// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-IAM-05-003

import (
	"net/http"
	"strconv"
	"testing"

	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The token-type rule names an organisation only to a person who may read the repository (LR-154).
func TestX26GetByIDTokenRefusal(t *testing.T) {
	unittest.PrepareTestEnv(t)
	defer registry.Replace(nil)
	blocked := func(org int64) registry.Value {
		return registry.Value{ScopeKind: registry.ScopeOrg, ScopeID: org, Key: registry.KeyTokenPolicyPersonal, Value: registry.TokenPolicyBlocked}
	}
	registry.Replace([]registry.Value{blocked(3), blocked(23)})
	const plain, restricted = int64(9601), int64(9602)
	require.NoError(t, tokenscope.SaveRestriction(t.Context(), &tokenscope.Restriction{TokenID: restricted, OwnerID: 3, RepoIDs: []int64{5}}))

	get := func(uid, token, repoID int64) (int, string) {
		id := strconv.FormatInt(repoID, 10)
		ctx, resp := contexttest.MockAPIContext(t, "repositories/"+id)
		contexttest.LoadUser(t, ctx, uid)
		ctx.Data[middleware.ContextDataKeyAuthCredential] = "access-token:" + strconv.FormatInt(token, 10)
		ctx.SetPathParam("id", id)
		GetByID(ctx)
		return resp.Code, resp.Body.String()
	}
	wantCode, want := get(8, plain, 999999)
	require.Equal(t, http.StatusNotFound, wantCode)
	for _, repoID := range []int64{3, 40} { // a private repository, and a public one of a private organisation
		code, body := get(8, plain, repoID)
		assert.Equal(t, wantCode, code, "repository %d", repoID)
		assert.Equal(t, want, body, "repository %d", repoID)
	}
	code, body := get(2, plain, 3)
	assert.Equal(t, http.StatusUnauthorized, code)
	assert.Contains(t, body, "rule token_policy")
	code, _ = get(2, restricted, 3)
	assert.Equal(t, http.StatusNotFound, code, "outside its restriction")
}
