// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"fmt"
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// SEC-S43f, BR-IAM-05-020: the calling credential limits the registry scopes of a new deploy token.
func TestCreateDeployTokenRegistryScopeNeedsCallerScope(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})

	routes := map[string]struct {
		handler  func(*context.APIContext)
		category string // the only scope the route itself needs
	}{
		"repo": {CreateRepoDeployToken, "write:repository"},
		"org":  {CreateOrgDeployToken, "write:organization"},
	}
	// credential is the scope list of the access token; "" is a session, "oauth" an OAuth token with scope all.
	cases := []struct {
		credential string
		scopes     []string
		code       int
	}{
		{"", []string{"read_repository"}, 201},
		{"", []string{"read_virtual_registry"}, 403},
		{"", []string{"write_package_registry"}, 403},
		{"", []string{"read_repository", "write_container_registry"}, 403},
		{"", []string{"write_package_registry", "bogus"}, 422},
		{"read:package", []string{"read_package_registry", "read_container_registry", "read_virtual_registry"}, 201},
		{"read:package", []string{"read_package_registry", "write_virtual_registry"}, 403},
		{"write:package", []string{"write_package_registry", "write_container_registry", "write_virtual_registry"}, 201},
		{"all", []string{"write_container_registry"}, 201},
		{"session", []string{"write_package_registry"}, 201},
		{"oauth", []string{"read_package_registry"}, 403},
		{"oauth", []string{"read_repository"}, 201},
	}
	count := func() int64 {
		n, err := db.GetEngine(t.Context()).Count(new(deploykey_model.DeployKey))
		require.NoError(t, err)
		return n
	}
	for route, r := range routes {
		for i, c := range cases {
			name := fmt.Sprintf("%s %d %q %v", route, i, c.credential, c.scopes)
			ctx, resp := contexttest.MockAPIContext(t, "POST /api/v1/deploy_tokens")
			ctx.Doer = doer
			ctx.Repo.Repository = repo
			ctx.Org = &context.APIOrganization{Organization: org}
			switch c.credential {
			case "session":
			case "oauth":
				ctx.Data["ApiTokenScope"] = auth_model.AccessTokenScopeAll
				ctx.Data[middleware.ContextDataKeyAuthCredential] = "oauth2-grant:1"
			case "":
				ctx.Data["ApiTokenScope"] = auth_model.AccessTokenScope(r.category)
			default:
				ctx.Data["ApiTokenScope"] = auth_model.AccessTokenScope(r.category + "," + c.credential)
			}
			web.SetForm(ctx, &api.SlithubCreateDeployTokenOption{Name: fmt.Sprintf("scope-%s-%d", route, i), Scopes: c.scopes})
			before := count()
			r.handler(ctx)
			require.Equal(t, c.code, resp.Code, "%s: %s", name, resp.Body.String())
			stored := int64(0)
			if c.code == http.StatusCreated {
				stored = 1
			}
			assert.Equal(t, before+stored, count(), name)
		}
	}
}
