// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package packages // slithub: BR-ADMIN-08-010

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestX25PackageOwnerWithoutSignIn: contract X25 item 5: without sign-in a package address answers a missing, a
// private, a public and a renamed name alike; with sign-in it answers as before.
func TestX25PackageOwnerWithoutSignIn(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.Service.RequireSignInViewStrict, true)()
	r := CommonRoutes()
	token := &auth_model.AccessToken{UID: 2, Name: "x25-packages", Scope: auth_model.AccessTokenScopeAll}
	require.NoError(t, auth_model.NewAccessToken(t.Context(), token))
	get := func(method, name, path, user string) (int, string, string) {
		req := httptest.NewRequest(method, "/"+name+path, nil)
		reqCtx, done := context.WithCancel(reqctx.NewRequestContextForTest(t))
		defer done()
		req = req.WithContext(slithub_ipallow.WithAddr(reqCtx, "192.0.2.7"))
		if user != "" {
			req.SetBasicAuth(user, token.Token)
		}
		resp := httptest.NewRecorder()
		r.ServeHTTP(resp, req)
		return resp.Code, resp.Header().Get("WWW-Authenticate"), strings.ReplaceAll(resp.Body.String(), name, "NAME")
	}
	nugetIndex := map[string]bool{"/nuget/": true, "/nuget/index.json": true, "/nuget/$metadata": true}
	paths := map[string]string{
		"/generic/x25/1/f": http.MethodGet, "/npm/x25": http.MethodGet, "/swift/login": http.MethodPost,
		"/vagrant/authenticate": http.MethodGet, "/nuget/": http.MethodGet, "/nuget/index.json": http.MethodGet, "/nuget/$metadata": http.MethodGet,
	}
	anonymous := func(msg string) {
		for path, method := range paths {
			code, auth, body := get(method, "x25-missing", path, "")
			want := http.StatusUnauthorized
			if nugetIndex[path] {
				want = http.StatusOK
			}
			assert.Equal(t, want, code, "%s %s", msg, path)
			for _, name := range []string{"user31", "user2", "olduser2"} {
				c, a, b := get(method, name, path, "")
				assert.Equal(t, strconv.Itoa(code)+auth+body, strconv.Itoa(c)+a+b, "%s %s %s", msg, path, name)
			}
		}
	}
	signedIn := func() (out []string) {
		for _, c := range [][2]string{{"x25-missing", "/generic/x25/1/f"}, {"user2", "/generic/x25/1/f"}, {"user2", "/nuget/index.json"}, {"user2", "/vagrant/authenticate"}} {
			code, _, body := get(http.MethodGet, c[0], c[1], "user2")
			out = append(out, strconv.Itoa(code)+body)
		}
		return out
	}
	anonymous("no list")
	before := signedIn()
	assert.True(t, strings.HasPrefix(before[0], "404"), before[0])
	assert.True(t, strings.HasPrefix(before[2], "200"), before[2])
	assert.True(t, strings.HasPrefix(before[3], "200"), before[3])

	// the instance list has one entry that does not hold the address of the caller
	require.NoError(t, slithub_ipallow_model.Insert(t.Context(), &slithub_ipallow_model.Entry{OwnerID: 0, CIDR: "198.51.100.0/24", CreatedBy: 1}))
	slithub_ipallow.ResetCache()
	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Where("1=1").Delete(new(slithub_ipallow_model.Entry))
		slithub_ipallow.ResetCache()
	})
	anonymous("instance list")
	assert.Equal(t, before, signedIn(), "the password still works")

	// a signed-in stranger outside the list of a private owner: the name comes back in lower case, as for a missing one
	require.NoError(t, slithub_ipallow_model.Insert(t.Context(), &slithub_ipallow_model.Entry{OwnerID: 23, CIDR: "198.51.100.0/24", CreatedBy: 1}))
	_, err := db.GetEngine(t.Context()).Where("owner_id = 0").Delete(new(slithub_ipallow_model.Entry))
	require.NoError(t, err)
	slithub_ipallow.ResetCache()
	code, _, body := get(http.MethodGet, "X25-MISSING", "/generic/x25/1/f", "user2")
	hidden, _, hiddenBody := get(http.MethodGet, "PRIVATED_ORG", "/generic/x25/1/f", "user2")
	assert.Equal(t, code, hidden)
	assert.Equal(t, strings.ReplaceAll(body, "x25-missing", "N"), strings.ReplaceAll(hiddenBody, "privated_org", "N"))
}
