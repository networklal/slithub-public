// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"net/http"
	"regexp"
	"slices"
)

type router int

const (
	routerAPI router = iota
	routerWeb
)

// row is one catalog line of S3 section 4.1: the actions a matching request counts on.
type row struct {
	router  router
	method  string
	pattern *regexp.Regexp
	actions []string // the signed-in action first; an "_anon" action counts only without a doer
}

// Patterns are code, not limits (D2); compiled once.
var catalog = func() []row {
	var rows []row
	add := func(r router, method string, actions []string, patterns ...string) {
		for _, p := range patterns {
			rows = append(rows, row{router: r, method: method, pattern: regexp.MustCompile(p), actions: actions})
		}
	}
	members := []string{"members"}
	search := []string{"search", "search_anon"}
	autocomplete := []string{"autocomplete", "autocomplete_anon"}
	add(routerAPI, "GET", members, `^/api/v1/orgs/[^/]+/(members|public_members)$`, `^/api/v1/teams/[0-9]+/members$`, `^/api/v1/repos/[^/]+/[^/]+/collaborators$`)
	add(routerAPI, "GET", search, `^/api/v1/(repos|users|repos/issues|topics)/search$`)
	add(routerWeb, "GET", search, `^/explore/(repos|users|organizations|code)$`, `^/[^/]+/[^/]+/search$`, `^/-/search$`, `^/.+/-/code$`, `^/.+/commits/.+/search$`)
	add(routerWeb, "GET", autocomplete, `^/user/search_candidates$`, `^/.+/teams/-/search$`, `^/.+/issues/search$`)
	add(routerWeb, "POST", []string{"oauth_token"}, `^/login/oauth/(access_token|revoke)$`)
	return rows
}()

var (
	dependencyProxyPattern = regexp.MustCompile(`^/v2/.+`)
	packagePattern         = regexp.MustCompile(`^/api/packages/([^/]+)/`)
)

// secondaryActions are skipped while ratelimit.secondary_enabled is false (D4).
var secondaryActions = []string{"content_create", "content_hour", "oauth_token"}

// applies reports whether action counts for a caller who is (or is not) signed in under the switch.
func applies(action string, signedIn, secondary bool) bool {
	if !secondary && slices.Contains(secondaryActions, action) {
		return false
	}
	switch action {
	case "search", "autocomplete":
		return signedIn
	case "search_anon", "autocomplete_anon":
		return !signedIn
	}
	return true
}

// matches lists the actions a request on r counts on, in catalog order, without repeats.
func matches(r router, method, path string, signedIn, secondary bool) []string {
	if method == http.MethodHead {
		method = http.MethodGet // chi_middleware.GetHead runs the GET handler for HEAD
	}
	var out []string
	for _, c := range catalog {
		if c.router != r || c.method != method || !c.pattern.MatchString(path) {
			continue
		}
		for _, a := range c.actions {
			if applies(a, signedIn, secondary) && !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

// serviceActions are counted at creation by countCreate, not by the catalog (A-40, X4-07); GET /api/v1/rate_limit
// still lists them.
var serviceActions = []string{"issue_create", "repo_create", "group_create", "repo_import", "content_create", "content_hour"}

// apiActions lists the actions with an API row, then the service actions, that apply to the caller (D7).
func apiActions(signedIn, secondary bool) []string {
	var out []string
	for _, c := range catalog {
		if c.router != routerAPI {
			continue
		}
		for _, a := range c.actions {
			if applies(a, signedIn, secondary) && !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	for _, a := range serviceActions {
		if applies(a, signedIn, secondary) && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}
