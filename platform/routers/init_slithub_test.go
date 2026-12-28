// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package routers

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"gitea.dev/modules/web"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAddressMiddlewareOnEveryMount (contract S47 Reading (d)): NormalRoutes registers the address middleware right
// after ProtocolMiddlewares, before any mount, so the handler of every mount sees the (forwarded) client address.
func TestAddressMiddlewareOnEveryMount(t *testing.T) {
	src, err := os.ReadFile("init.go")
	require.NoError(t, err)
	body := string(src)
	i := strings.Index(body, "r.BeforeRouting(common.ProtocolMiddlewares()...)")
	j := strings.Index(body, "r.BeforeRouting(slithub_ipallow.Middleware)")
	k := strings.Index(body, `r.Mount("/", web_routers.Routes())`)
	require.True(t, i > 0 && j > i && k > j, "the middleware line sits after ProtocolMiddlewares and before the mounts")

	r := web.NewRouter()
	r.BeforeRouting(slithub_ipallow.Middleware)
	seen := map[string]string{}
	for _, mount := range []string{"/", "/api/v1", "/api/graphql", "/api/packages", "/v2"} {
		sub := web.NewRouter()
		sub.Get("/*", func(w http.ResponseWriter, req *http.Request) {
			seen[mount] = slithub_ipallow.AddrFrom(req.Context())
		})
		r.Mount(mount, sub)
	}
	for mount, path := range map[string]string{"/": "/org3", "/api/v1": "/api/v1/repos/a/b", "/api/graphql": "/api/graphql/x", "/api/packages": "/api/packages/o/generic/p", "/v2": "/v2/o/i/manifests/latest"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "192.0.2.7:4711" // as ForwardedHeadersHandler leaves it for a trusted proxy
		r.ServeHTTP(httptest.NewRecorder(), req)
		assert.Equal(t, "192.0.2.7", seen[mount], mount)
	}
}
