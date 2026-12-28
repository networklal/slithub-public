// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registrygate

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	deploykey_model "gitea.dev/models/deploykey"
	packages_model "gitea.dev/models/packages"
	"gitea.dev/models/perm"
	deploytoken_model "gitea.dev/models/slithub/deploytoken"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestProjectTokenOtherTypes401: rulings P2, P22 (contract S43b section 2): PackageGate refuses a project token on
// every format but generic and on a generic package of another repository; a group token and a user pass; ImageGate
// refuses a project token on an image linked elsewhere and lets a new name through only with the write scope.
func TestProjectTokenOtherTypes401(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	addKey := func(repoID int64, name, scopes string) int64 {
		key, err := deploykey_model.AddDeployKeyToken(ctx, repoID, name, perm.AccessModeNone)
		require.NoError(t, err)
		require.NoError(t, deploytoken_model.Insert(ctx, &deploytoken_model.Side{KeyID: key.ID, Scopes: scopes}))
		return key.ID
	}
	project := addKey(1, "p", "write_package_registry,write_container_registry")
	group, err := deploytoken_model.NewGroupToken(ctx, 3, "g", perm.AccessModeNone, &deploytoken_model.Side{Scopes: "read_package_registry"})
	require.NoError(t, err)
	for _, p := range []struct {
		typ  packages_model.Type
		name string
		repo int64
	}{{packages_model.TypeGeneric, "mine", 1}, {packages_model.TypeGeneric, "theirs", 2}, {packages_model.TypeContainer, "img-theirs", 2}} {
		pkg, err := packages_model.TryInsertPackage(ctx, &packages_model.Package{OwnerID: 2, Type: p.typ, Name: p.name, LowerName: p.name})
		require.NoError(t, err)
		require.NoError(t, packages_model.SetRepositoryLink(ctx, pkg.ID, p.repo))
	}

	run := func(gate func(*context.Context), doer *user_model.User, scope auth_model.AccessTokenScope, path string, params map[string]string) int {
		c, resp := contexttest.MockContext(t, path)
		c.Doer = doer
		c.Package = &context.Package{Owner: owner, AccessMode: perm.AccessModeWrite}
		if scope != "" {
			c.Data["ApiTokenScope"] = scope
		}
		for k, v := range params {
			c.SetPathParam(k, v)
		}
		gate(c)
		if resp.Code == 0 || !c.Written() {
			return http.StatusOK
		}
		return resp.Code
	}
	pd := user_model.NewDeployKeyUserWithKeyID(project)
	w := auth_model.AccessTokenScope(auth_model.AccessTokenScopeWritePackage)
	r := auth_model.AccessTokenScope(auth_model.AccessTokenScopeReadPackage)
	for _, format := range []string{"npm", "maven", "pypi", "nuget", "conan"} {
		assert.Equal(t, http.StatusUnauthorized, run(PackageGate, pd, w, "/api/packages/user2/"+format+"/x", nil), format)
	}
	gen := func(name string) map[string]string { return map[string]string{"packagename": name} }
	assert.Equal(t, http.StatusOK, run(PackageGate, pd, w, "/api/packages/user2/generic/mine/1/f", gen("mine")))
	assert.Equal(t, http.StatusUnauthorized, run(PackageGate, pd, w, "/api/packages/user2/generic/theirs/1/f", gen("theirs")))
	assert.Equal(t, http.StatusOK, run(PackageGate, pd, w, "/api/packages/user2/generic/new/1/f", gen("new")), "a new name with write")
	assert.Equal(t, http.StatusUnauthorized, run(PackageGate, pd, r, "/api/packages/user2/generic/new/1/f", gen("new")), "a new name without write")
	assert.Equal(t, http.StatusOK, run(PackageGate, user_model.NewDeployKeyUserWithKeyID(group.ID), r, "/api/packages/user2/npm/x", nil), "a group token on another format")
	assert.Equal(t, http.StatusOK, run(PackageGate, owner, "", "/api/packages/user2/npm/x", nil), "a user")

	img := func(name string) map[string]string { return map[string]string{"image": name} }
	assert.Equal(t, http.StatusUnauthorized, run(ImageGate, pd, w, "/v2/user2/img-theirs/manifests/v1", img("img-theirs")))
	assert.Equal(t, http.StatusOK, run(ImageGate, pd, w, "/v2/user2/img-new/manifests/v1", img("img-new")))
	assert.Equal(t, http.StatusUnauthorized, run(ImageGate, pd, r, "/v2/user2/img-new/manifests/v1", img("img-new")))
	assert.Equal(t, http.StatusUnauthorized, run(ImageGate, pd, w, "POST /v2/user2/img-new/blobs/uploads?mount=sha256:1&from=user2/img-theirs", img("img-new")), "mount from an image linked elsewhere")
	assert.Equal(t, http.StatusUnauthorized, run(ImageGate, pd, w, "POST /v2/user2/img-new/blobs/uploads?mount=sha256:1", img("img-new")), "project token mount without from")

	// A group token of org3 with the container write scope may mount only from an owner in its reach (ruling P24).
	org3 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	gw, err := deploytoken_model.NewGroupToken(ctx, 3, "gw", perm.AccessModeNone, &deploytoken_model.Side{Scopes: "write_container_registry"})
	require.NoError(t, err)
	gd := user_model.NewDeployKeyUserWithKeyID(gw.ID)
	runOrg3 := func(path string) int {
		c, resp := contexttest.MockContext(t, path)
		c.Doer = gd
		c.Package = &context.Package{Owner: org3, AccessMode: perm.AccessModeWrite}
		c.Data["ApiTokenScope"] = w
		c.SetPathParam("image", "img")
		ImageGate(c)
		if resp.Code == 0 || !c.Written() {
			return http.StatusOK
		}
		return resp.Code
	}
	assert.Equal(t, http.StatusUnauthorized, runOrg3("POST /v2/org3/img/blobs/uploads?mount=sha256:1&from=limited_org/x"), "group token mount from an outside limited organisation")
	assert.Equal(t, http.StatusUnauthorized, runOrg3("POST /v2/org3/img/blobs/uploads?mount=sha256:1&from=user2/img-theirs"), "group token mount from an outside public owner")
	assert.Equal(t, http.StatusUnauthorized, runOrg3("POST /v2/org3/img/blobs/uploads?mount=sha256:1"), "group token mount without from")
	assert.Equal(t, http.StatusOK, runOrg3("POST /v2/org3/img/blobs/uploads?mount=sha256:1&from=org3/other"),"group token mount inside its organisation")
	assert.Equal(t, http.StatusOK, runOrg3("/v2/org3/img/manifests/v1"), "group token without a mount")
}
