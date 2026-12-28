// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package pendingrepo lists the routes a manager of a repository pending deletion may still reach (contract
// W18-REPO01a D1, D2, BR-REPO-01-027). Everything else answers 404 as for any hidden repository.
package pendingrepo

import (
	"net/http"
	"strings"

	"gitea.dev/modules/slithub/grouptree"
)

// RequestPath is the path of req as this package compares it (BR-REPO-01-027): for a repository of a subgroup, with
// the group path replaced by the internal owner name the route parameters carry. The router has already removed the
// sub-URL from req.URL.Path (modules/web/router.go), so it is not trimmed again (H10).
func RequestPath(req *http.Request) string {
	p := req.URL.Path
	if rp, _ := grouptree.Rewrite(p, ""); rp != "" {
		p = rp
	}
	return p
}

// sub returns the part of path after prefix, or false when path is not under prefix.
func sub(path, prefix string) (string, bool) {
	if !strings.HasPrefix(path, prefix) {
		return "", false
	}
	return path[len(prefix):], true
}

// WebAllowed reports whether a web request to path (without the sub-URL) is on the allow-list of the repository
// owner/repo. A path outside /{owner}/{repo} gives false (fail closed).
func WebAllowed(method, path, owner, repo string) bool {
	s, ok := sub(path, "/"+owner+"/"+repo)
	if !ok {
		return false
	}
	switch s {
	case "", "/":
		return method == http.MethodGet || method == http.MethodHead
	case "/settings":
		return method == http.MethodGet || method == http.MethodPost
	case "/settings/restore":
		return method == http.MethodPost
	}
	return false
}

// IsSettings reports whether path is exactly the settings page of owner/repo (not a suffix match: a repository
// named settings has the path /{owner}/settings and a home page of that name is not its settings page).
func IsSettings(path, owner, repo string) bool {
	return path == "/"+owner+"/"+repo+"/settings"
}

// APIAllowed is WebAllowed for the API, mounted at /api/v1/repos/{owner}/{repo}.
func APIAllowed(method, path, owner, repo string) bool {
	s, ok := sub(path, "/api/v1/repos/"+owner+"/"+repo)
	if !ok {
		return false
	}
	switch s {
	case "":
		return method == http.MethodGet || method == http.MethodDelete
	case "/restore":
		return method == http.MethodPost
	}
	return false
}
