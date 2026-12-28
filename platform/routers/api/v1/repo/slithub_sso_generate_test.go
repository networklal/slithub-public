// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-IAM-03-008

import (
	"context"
	"net/http"
	"testing"

	repo_model "gitea.dev/models/repo"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGenerateRefusesSSOEnforcedOrg: generating from a template into an SSO-enforcing organisation is refused for a
// member whose token is not authorized for it, allowed once it is; the doer's own namespace is never refused
// (contract X17 4.1).
func TestGenerateRefusesSSOEnforcedOrg(t *testing.T) {
	unittest.PrepareTestEnv(t)
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(t.Context(), 3, 1))
	t.Cleanup(func() {
		require.NoError(t, slithub_ssoenforce_model.DeleteEnforcement(context.Background(), 3))
		slithub_ssoenforce_model.ResetCache()
	})
	slithub_ssoenforce_model.ResetCache()

	const token = 991
	generate := func(owner, name string) (int, string) {
		ctx, resp := contexttest.MockAPIContext(t, "user27/template1/generate")
		contexttest.LoadUser(t, ctx, 2) // user 2 owns org 3 (can_create_org_repo) and is no administrator
		contexttest.LoadRepo(t, ctx, 44)
		ctx.Data[middleware.ContextDataKeyAuthCredential] = "access-token:991"
		web.SetForm(ctx, &api.GenerateRepoOption{Owner: owner, Name: name, Topics: true})
		Generate(ctx)
		return resp.Code, resp.Body.String()
	}

	code, body := generate("org3", "x17-gen-refused")
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, body, "rule sso_enforce")
	unittest.AssertNotExistsBean(t, &repo_model.Repository{OwnerID: 3, LowerName: "x17-gen-refused"})
	code, body = generate("user2", "x17-gen-own")
	assert.Equal(t, http.StatusCreated, code, "the own namespace with the unauthorized token: "+body)

	_, err := slithub_ssoenforce_model.InsertAuthorization(t.Context(), &slithub_ssoenforce_model.Authorization{OwnerID: 3, UserID: 2, Kind: slithub_ssoenforce_model.KindToken, CredentialID: token, CreatedBy: 2})
	require.NoError(t, err)
	code, body = generate("org3", "x17-gen-allowed")
	assert.Equal(t, http.StatusCreated, code, body)
}
