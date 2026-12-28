// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package container_test // slithub: BR-ORG-04-018

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	slithub_deploytoken_model "gitea.dev/models/slithub/deploytoken"
	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/reqctx"
	packages_router "gitea.dev/routers/api/packages"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMountCredentialRoute (contract S47 4.11): through the real /v2 routes, a public-only token gets no mount from
// a source that is not public; the same user with an unrestricted token does.
func TestMountCredentialRoute(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	r := packages_router.ContainerRoutes()
	token := func(uid int64, name string, scope auth_model.AccessTokenScope) string {
		tok := &auth_model.AccessToken{UID: uid, Name: name, Scope: scope}
		require.NoError(t, auth_model.NewAccessToken(t.Context(), tok))
		return tok.Token
	}
	post := func(user, secret, path, body string) *httptest.ResponseRecorder {
		return serve(t, r, user, secret, http.MethodPost, path, body)
	}
	data := "s47 route bytes"
	sum := sha256.Sum256([]byte(data))
	digest := "sha256:" + hex.EncodeToString(sum[:])

	resp := post("user1", token(1, "s47-seed", auth_model.AccessTokenScopeAll), "/privated_org/app/blobs/uploads?digest="+digest, data)
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())

	mount := "/user5/dst/blobs/uploads?from=privated_org/app&mount=" + digest
	resp = post("user5", token(5, "s47-public", "public-only,write:package"), mount, "")
	assert.Equal(t, http.StatusAccepted, resp.Code, resp.Body.String())
	resp = post("user5", token(5, "s47-full", "write:package"), mount, "")
	assert.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())

	// compound case: the source's address rule refuses as well (the requests carry no address)
	listSource(t)
	public := token(5, "s47-public-2", "public-only,write:package")
	full := token(5, "s47-full-2", "write:package")
	compound := "/user5/compound/blobs/uploads?from=privated_org/app&mount=" + digest
	resp = post("user5", public, compound, "")
	assert.Equal(t, http.StatusAccepted, resp.Code, "the answer of an unknown source: %s", resp.Body.String())
	resp = post("user5", full, compound, "")
	assert.Equal(t, http.StatusForbidden, resp.Code, "an unrestricted credential: %s", resp.Body.String())

	// a direct read of that source with the public-only credential: the answer of an unknown owner
	read := func(secret, owner string) *httptest.ResponseRecorder {
		return serve(t, r, "user5", secret, http.MethodGet, "/"+owner+"/app/tags/list", "")
	}
	unknown, concealed := read(public, "no-such-owner"), read(public, "privated_org")
	assert.Equal(t, http.StatusNotFound, unknown.Code)
	assert.Equal(t, unknown.Code, concealed.Code, concealed.Body.String())
	assert.Equal(t, unknown.Body.String(), strings.ReplaceAll(concealed.Body.String(), "privated_org", "no-such-owner"))
	assert.Equal(t, http.StatusForbidden, read(full, "privated_org").Code, "control")
}

// TestPackageRefusalRouteGuard (contract S47 4.12): through the real /v2 routes, a deploy token outside its reach
// keeps the route guard's 401 when the owner has an address list; a token inside its reach gets the 403.
func TestPackageRefusalRouteGuard(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	r := packages_router.ContainerRoutes()
	deploy := func(orgID int64, name string) string {
		key, err := slithub_deploytoken_model.NewGroupToken(t.Context(), orgID, name, perm.AccessModeNone, &slithub_deploytoken_model.Side{Scopes: "read_container_registry"})
		require.NoError(t, err)
		return key.Token
	}
	inside, outside := deploy(23, "s47-in"), deploy(3, "s47-out")
	read := func(secret string) int {
		return serve(t, r, "deploy", secret, http.MethodGet, "/privated_org/app/tags/list", "").Code
	}
	assert.Equal(t, http.StatusUnauthorized, read(outside), "no list")
	assert.NotEqual(t, http.StatusUnauthorized, read(inside), "control: the token in reach passes the guard")
	listSource(t)
	assert.Equal(t, http.StatusUnauthorized, read(outside), "outside its reach")
	assert.Equal(t, http.StatusForbidden, read(inside), "inside its reach")
}

// serve sends one request with Basic credentials and no client address through the registry routes.
func serve(t *testing.T, r http.Handler, user, secret, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	reqCtx, done := context.WithCancel(reqctx.NewRequestContextForTest(t))
	defer done()
	req = req.WithContext(reqCtx)
	req.SetBasicAuth(user, secret)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp := httptest.NewRecorder()
	r.ServeHTTP(resp, req)
	return resp
}

// listSource gives the source organisation 23 an address list until the test ends.
func listSource(t *testing.T) {
	require.NoError(t, slithub_ipallow_model.Insert(t.Context(), &slithub_ipallow_model.Entry{OwnerID: 23, CIDR: "192.0.2.0/24", CreatedBy: 1}))
	slithub_ipallow.ResetCache()
	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Where("owner_id = ?", 23).Delete(new(slithub_ipallow_model.Entry))
		slithub_ipallow.ResetCache()
	})
}
