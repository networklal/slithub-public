// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package isolation

import (
	"net/http"

	"gitea.dev/modules/json"
	"gitea.dev/modules/slithub/contenthost"

	"github.com/go-chi/chi/v5"
)

// registryRoutePath is the path the router matches (chi: RoutePath, else RawPath, else Path), so that no spelling
// counts as a registry path here and routes elsewhere.
func registryRoutePath(req *http.Request) string {
	if c := chi.RouteContext(req.Context()); c != nil && c.RoutePath != "" {
		return c.RoutePath
	}
	if req.URL.RawPath != "" {
		return req.URL.RawPath
	}
	return req.URL.Path
}

// serveRegistry is the registry host (contract S50b 4.2): registry paths only, no session, and every answer
// sandboxed and free of cookies. Token sign-in and every permission check run unchanged behind it.
func serveRegistry(w http.ResponseWriter, req *http.Request, next http.Handler) {
	dropSession(req.Header)
	a := &answer{ResponseWriter: w, req: req}
	if contenthost.IsRegistryPath(registryRoutePath(req)) {
		next.ServeHTTP(a, req)
	} else {
		http.Error(a, http.StatusText(http.StatusNotFound), http.StatusNotFound)
	}
	if !a.wrote {
		a.WriteHeader(http.StatusOK) // net/http would send the header past this writer
	}
}

type registryRefusal struct {
	Errors  []registryError `json:"errors"`
	Message string          `json:"message"`
	URL     string          `json:"url"`
}

type registryError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// refuseRegistryPath is the one answer of every other host to a registry path while the registry host is active: no
// lookup and no credential check, so it tells nothing about an owner or a package (contract S50b D3).
func refuseRegistryPath(w http.ResponseWriter) {
	address := contenthost.RegistryBase().String()
	message := "rule subdomain_isolation: package and container registries are served from " + address
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(registryRefusal{
		Errors: []registryError{{Code: "UNSUPPORTED", Message: message}}, Message: message, URL: address,
	})
}
