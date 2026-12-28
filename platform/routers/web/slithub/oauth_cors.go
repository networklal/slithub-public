// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	"gitea.dev/modules/setting"

	"github.com/go-chi/cors"
)

// OAuthCORS wraps the /login/oauth public endpoints (contract S20, BR-API-04-013 #2): while [cors] is enabled the
// administrator's upstream policy applies unchanged; otherwise an open policy without credentials and without
// Max-Age. An OPTIONS request that is not a preflight answers 405 and never reaches the handler, as upstream.
func OAuthCORS(upstream func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	open := cors.Handler(cors.Options{
		AllowedOrigins: []string{"*"},
		AllowedMethods: []string{http.MethodGet, http.MethodPost, http.MethodOptions},
		AllowedHeaders: []string{"Authorization", "Content-Type"},
	})
	return func(next http.Handler) http.Handler {
		up, op := upstream(next), open(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if setting.CORSConfig.Enabled {
				up.ServeHTTP(w, r)
				return
			}
			if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") == "" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			op.ServeHTTP(w, r)
		})
	}
}
