// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pendingrepo

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"

	"github.com/stretchr/testify/assert"
)

func TestWebAllowed(t *testing.T) {
	for _, c := range []struct {
		method, path string
		want         bool
	}{
		{"GET", "/u/r", true}, {"HEAD", "/u/r", true}, {"GET", "/u/r/", true}, {"GET", "/u/r/settings", true},
		{"POST", "/u/r/settings", true}, {"POST", "/u/r/settings/restore", true}, {"GET", "/u/r.rss", false},
		{"POST", "/u/r", false}, {"GET", "/u/r/issues", false}, {"POST", "/u/r/action/star", false},
		{"POST", "/u/r/settings/collaboration", false}, {"GET", "/u/r/settings/restore", false},
		{"GET", "/u/x", false}, {"GET", "/u/rr", false}, {"GET", "/api/v1/user/starred/u/r", false},
	} {
		assert.Equal(t, c.want, WebAllowed(c.method, c.path, "u", "r"), "%s %s", c.method, c.path)
	}
	// a repository named settings (L1): its home is not its settings page
	assert.True(t, WebAllowed("GET", "/u/settings", "u", "settings"))
	assert.True(t, WebAllowed("GET", "/u/settings/settings", "u", "settings"))
	assert.False(t, WebAllowed("POST", "/u/settings", "u", "settings"))
	assert.True(t, WebAllowed("POST", "/u/settings/settings", "u", "settings"))
	assert.True(t, WebAllowed("POST", "/u/settings/settings/restore", "u", "settings"))
}

func TestIsSettings(t *testing.T) {
	assert.True(t, IsSettings("/u/r/settings", "u", "r"))
	assert.False(t, IsSettings("/u/r/settings/restore", "u", "r"))
	assert.False(t, IsSettings("/u/r", "u", "r"))
	assert.False(t, IsSettings("/u/settings", "u", "settings"))
	assert.True(t, IsSettings("/u/settings/settings", "u", "settings"))
	assert.False(t, IsSettings("/x/u/r/settings", "u", "r"))
}

func TestAPIAllowed(t *testing.T) {
	for _, c := range []struct {
		method, path string
		want         bool
	}{
		{"GET", "/api/v1/repos/u/r", true}, {"DELETE", "/api/v1/repos/u/r", true}, {"POST", "/api/v1/repos/u/r/restore", true},
		{"PATCH", "/api/v1/repos/u/r", false}, {"POST", "/api/v1/repos/u/r/transfer", false},
		{"GET", "/api/v1/repos/u/r/issues", false}, {"GET", "/api/v1/repos/u/r/raw/main/x", false},
		{"GET", "/api/v1/repos/u/r/releases/download/v1/a", false}, {"POST", "/api/v1/repos/u/r/settings/collaboration", false},
		{"GET", "/api/v1/repos/u/r/archive/main.zip", false}, {"GET", "/api/v1/repos/u/r/", false},
		{"GET", "/api/v1/repos/u/r/notifications", false},
		{"GET", "/api/v1/user/starred/u/r", false}, {"PUT", "/api/v1/user/starred/u/r", false}, {"DELETE", "/api/v1/user/starred/u/r", false},
		{"GET", "/api/v1/repos/u/x", false}, {"GET", "/repos/u/r", false},
	} {
		assert.Equal(t, c.want, APIAllowed(c.method, c.path, "u", "r"), "%s %s", c.method, c.path)
	}
}

func TestRequestPath(t *testing.T) {
	old := setting.AppSubURL
	t.Cleanup(func() { setting.AppSubURL = old })
	setting.AppSubURL = "/rootg" // H10: a root group whose name starts with the sub-URL text; the router has removed the sub-URL already
	grouptree.Replace([]grouptree.Node{{OrgID: 3, ParentID: 99, Segment: "child", Depth: 1}}, map[int64]string{99: "rootg"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	get := func(p string) string { return RequestPath(httptest.NewRequest(http.MethodGet, p, nil)) }
	assert.Equal(t, "/user2/repo1", get("/user2/repo1"))
	assert.Equal(t, "/"+grouptree.InternalName(3)+"/repo3/settings", get("/rootg/child/repo3/settings"))
}
