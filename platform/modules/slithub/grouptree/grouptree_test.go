// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package grouptree

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
)

// g1 (1) -> g2 (12) -> old (13); g2root (2) -> old (14); redirects g1/old -> 14, g1/g2/old -> 14
func fill() {
	Replace([]Node{
		{OrgID: 12, ParentID: 1, Segment: "g2", Depth: 2},
		{OrgID: 13, ParentID: 12, Segment: "deep", Depth: 3},
		{OrgID: 14, ParentID: 2, Segment: "old", Depth: 2},
		{OrgID: 99, ParentID: 77, Segment: "orphan", Depth: 2},
	}, map[int64]string{1: "g1", 2: "g2"}, []Redirect{{LowerOldPath: "g1/old", OrgID: 14}, {LowerOldPath: "g1/g2/old", OrgID: 14}})
}

func TestRewrite(t *testing.T) {
	fill()
	cases := map[string]string{
		"/user2/repo1/src/branch/main": "",
		"/g1/g2/r/info/refs":           "/sg-12/r/info/refs",
		"/g1/g2":                       "/sg-12",
		"/G1/G2/r":                     "/sg-12/r",
		"/g1/g2/deep/r":                "/sg-13/r",
		"/api/v1/repos/g1/g2":          "",
		"/g1":                          "",
	}
	for in, want := range cases {
		got, moved := Rewrite(in, "")
		assert.Equal(t, want, got, in)
		assert.Nil(t, moved, in)
	}

	p, moved := Rewrite("/g1/old/r", "x=1")
	assert.Equal(t, "/sg-14/r", p)
	assert.Equal(t, &Moved{Location: "/g2/old/r?x=1", OrgID: 14}, moved)

	p, moved = Rewrite("/g1/old", "")
	assert.Equal(t, "/sg-14", p)
	assert.Equal(t, "/g2/old", moved.Location)

	_, moved = Rewrite("/g1/g2/old/r", "")
	assert.NotNil(t, moved)

	defer test.MockVariableValue(&setting.AppSubURL, "/sub")()
	_, moved = Rewrite("/g1/old/r", "x=1")
	assert.Equal(t, "/sub/g2/old/r?x=1", moved.Location)
}

func TestMiddleware(t *testing.T) {
	fill()
	var got *Moved
	var path string
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = MovedFrom(r.Context())
		path = chi.RouteContext(r.Context()).RoutePath
	}))
	req := httptest.NewRequest(http.MethodGet, "/g1/old/r", nil)
	rctx := chi.NewRouteContext()
	rctx.RoutePath = "/g1/old/r"
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, "/sg-14/r", path)
	assert.NotNil(t, got)
	assert.Equal(t, int64(14), got.OrgID)
	assert.Equal(t, 0, rec.Body.Len())
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestLookups(t *testing.T) {
	fill()
	assert.Equal(t, "sg-12", OwnerName("g1/g2"))
	assert.Equal(t, "sg-14", OwnerName("g1/old"))
	assert.Equal(t, "user2", OwnerName("user2"))
	assert.Equal(t, []int64{12, 1}, Ancestors(13))
	assert.Nil(t, Ancestors(1))
	assert.Equal(t, 3, Depth(13))
	assert.Equal(t, 1, Depth(1))
	assert.Equal(t, 2, Height(1))
	assert.False(t, IsSubgroup(99), "orphan dropped")
	assert.True(t, HasChild(1, "G2"))
	p, ok := PathOf(13)
	assert.True(t, ok)
	assert.Equal(t, "g1/g2/deep", p)
	assert.True(t, IsInternalName("SG-5"))
	assert.False(t, IsInternalName("sg-x"))
}

func TestFixCloneLink(t *testing.T) {
	fill()
	ssh, scp, https := "ssh://git@h:2222/sg-12/r.git", "git@h:sg-12/r.git", "https://h/sg-12/r.git"
	FixCloneLink(12, "sg-12", "r", &ssh, &scp, &https)
	assert.Equal(t, "ssh://git@h:2222/g1/g2/r.git", ssh)
	assert.Equal(t, "git@h:g1/g2/r.git", scp)
	assert.Equal(t, "https://h/g1/g2/r.git", https)
}

func TestSplitRepoPath(t *testing.T) {
	o, r, ok := SplitRepoPath("a/b/c")
	assert.Equal(t, []any{"a/b", "c", true}, []any{o, r, ok})
	o, r, ok = SplitRepoPath("o/r")
	assert.Equal(t, []any{"o", "r", true}, []any{o, r, ok})
	_, _, ok = SplitRepoPath("x")
	assert.False(t, ok)
	_, _, ok = SplitRepoPath("/x")
	assert.False(t, ok)
}
