// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package grouptree holds the group tree in memory and maps full group paths to internal owner names (F5).
// models/slithub/group fills it; the path rewrite reads only this cache, so it costs no query.
package grouptree

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"

	"github.com/go-chi/chi/v5"
)

// Node is one subgroup: its organisation, its parent and its path segment.
type Node struct {
	OrgID, ParentID int64
	Segment         string
	Depth           int
}

// Redirect maps an old lower-case path of a moved group to the group.
type Redirect struct {
	LowerOldPath string
	OrgID        int64
}

// Moved is a redirect hit of the rewrite: where the old path lives now, and the moved group.
type Moved struct {
	Location string
	OrgID    int64
}

type tree struct {
	nodes     map[int64]*Node
	children  map[int64]map[string]int64 // parent -> lower segment -> child
	roots     map[string]int64           // lower root name -> root org ID (roots with children only)
	rootNames map[int64]string
	redirects map[string]int64
}

// shortcut: in-process cache, one node; a reload signal when there are more nodes.
var (
	mu  sync.RWMutex
	cur = &tree{nodes: map[int64]*Node{}, children: map[int64]map[string]int64{}, roots: map[string]int64{}, rootNames: map[int64]string{}, redirects: map[string]int64{}}
)

// Replace swaps the cache; nodes whose parent is missing are dropped with a warning.
func Replace(nodes []Node, rootNames map[int64]string, redirects []Redirect) {
	t := &tree{nodes: map[int64]*Node{}, children: map[int64]map[string]int64{}, roots: map[string]int64{}, rootNames: map[int64]string{}, redirects: map[string]int64{}}
	all := make(map[int64]Node, len(nodes))
	for _, n := range nodes {
		all[n.OrgID] = n
	}
	// keep a node only when its chain reaches a named root without a cycle
	ok := func(n Node) bool {
		seen := map[int64]bool{n.OrgID: true}
		for p := n.ParentID; ; {
			if _, isRoot := rootNames[p]; isRoot {
				return true
			}
			pn, has := all[p]
			if !has || seen[p] {
				return false
			}
			seen[p] = true
			p = pn.ParentID
		}
	}
	for _, n := range nodes {
		if !ok(n) {
			log.Warn("slithub group tree: dropping group %d: parent %d missing", n.OrgID, n.ParentID)
			continue
		}
		c := n
		t.nodes[n.OrgID] = &c
		if t.children[n.ParentID] == nil {
			t.children[n.ParentID] = map[string]int64{}
		}
		t.children[n.ParentID][strings.ToLower(n.Segment)] = n.OrgID
		if name, isRoot := rootNames[n.ParentID]; isRoot {
			t.roots[strings.ToLower(name)] = n.ParentID
			t.rootNames[n.ParentID] = name
		}
	}
	for _, r := range redirects {
		t.redirects[strings.ToLower(r.LowerOldPath)] = r.OrgID
		if _, isNode := t.nodes[r.OrgID]; !isNode { // a redirect to a group that became top-level (BR-ORG-01-034)
			if name, isRoot := rootNames[r.OrgID]; isRoot {
				t.rootNames[r.OrgID] = name
			}
		}
	}
	mu.Lock()
	cur = t
	mu.Unlock()
}

func get() *tree {
	mu.RLock()
	defer mu.RUnlock()
	return cur
}

// InternalName is the owner name of a subgroup.
func InternalName(orgID int64) string { return "sg-" + strconv.FormatInt(orgID, 10) }

var internalNameRe = regexp.MustCompile(`(?i)^sg-[0-9]+$`)

// IsInternalName reports whether name has the form of a subgroup's internal name.
func IsInternalName(name string) bool { return internalNameRe.MatchString(name) }

// pathOf is the escaped full path of a subgroup in t.
func (t *tree) pathOf(orgID int64) (string, bool) {
	var segs []string
	id := orgID
	for {
		n, ok := t.nodes[id]
		if !ok {
			break
		}
		segs = append(segs, url.PathEscape(n.Segment))
		id = n.ParentID
	}
	root, ok := t.rootNames[id]
	if len(segs) == 0 || !ok {
		return "", false
	}
	segs = append(segs, url.PathEscape(root))
	for i, j := 0, len(segs)-1; i < j; i, j = i+1, j-1 {
		segs[i], segs[j] = segs[j], segs[i]
	}
	return strings.Join(segs, "/"), true
}

// match descends segs from a cached root; it returns the number of matched segments and the last node
// (i = 1, id = 0 when segs[0] is not a cached root).
func (t *tree) match(segs []string) (int, int64) {
	id, ok := t.roots[strings.ToLower(segs[0])]
	if !ok {
		return 1, 0
	}
	i := 1
	for i < len(segs) {
		c, ok := t.children[id][strings.ToLower(segs[i])]
		if !ok {
			break
		}
		id, i = c, i+1
	}
	return i, id
}

func withRest(head string, rest []string) string {
	if len(rest) == 0 {
		return head
	}
	return head + "/" + strings.Join(rest, "/")
}

// Rewrite applies D4 to a route path: ("", nil) unchanged; (new, nil) rewritten; (internal path, moved) on a redirect hit.
func Rewrite(routePath, rawQuery string) (string, *Moved) {
	segs := strings.Split(strings.TrimPrefix(routePath, "/"), "/")
	n := len(segs)
	if n < 2 {
		return "", nil
	}
	t := get()
	i, id := t.match(segs)
	if n > i {
		if target, hit := t.redirects[strings.ToLower(strings.Join(segs[:i+1], "/"))]; hit {
			if p, ok := t.pathOf(target); ok {
				rest := segs[i+1:]
				loc := withRest(setting.AppSubURL+"/"+p, rest)
				if rawQuery != "" {
					loc += "?" + rawQuery
				}
				return withRest("/"+InternalName(target), rest), &Moved{Location: loc, OrgID: target}
			}
			if name, ok := t.rootName(target); ok { // the target became a top-level group (BR-ORG-01-034)
				rest := segs[i+1:]
				loc := withRest(setting.AppSubURL+"/"+url.PathEscape(name), rest)
				if rawQuery != "" {
					loc += "?" + rawQuery
				}
				return withRest("/"+name, rest), &Moved{Location: loc, OrgID: target}
			}
		}
	}
	if i > 1 {
		return withRest("/"+InternalName(id), segs[i:]), nil
	}
	return "", nil
}

type movedKey struct{}

// Middleware rewrites chi's RoutePath before routing and stores a redirect hit; it never writes a response (D4a).
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if chiCtx := chi.RouteContext(req.Context()); chiCtx != nil {
			p, moved := Rewrite(chiCtx.RoutePath, req.URL.RawQuery)
			if p != "" {
				chiCtx.RoutePath = p
			}
			if moved != nil {
				req = req.WithContext(context.WithValue(req.Context(), movedKey{}, moved))
			}
		}
		next.ServeHTTP(w, req)
	})
}

// MovedFrom returns the redirect hit stored by Middleware, nil when none.
func MovedFrom(ctx context.Context) *Moved {
	m, _ := ctx.Value(movedKey{}).(*Moved)
	return m
}

// OwnerName maps an SSH owner path ("g1/g2" or a redirected old path) to the internal name; anything else is unchanged.
func OwnerName(path string) string {
	if !strings.Contains(path, "/") {
		return path
	}
	t := get()
	segs := strings.Split(path, "/")
	if i, id := t.match(segs); i == len(segs) && i > 1 {
		return InternalName(id)
	}
	if target, hit := t.redirects[strings.ToLower(path)]; hit {
		if name, ok := t.rootName(target); ok { // the target became a top-level group (BR-ORG-01-034)
			return name
		}
		return InternalName(target)
	}
	return path
}

// rootName is the name of a group that is a root (no tree row) and known to the cache.
func (t *tree) rootName(orgID int64) (string, bool) {
	if _, isNode := t.nodes[orgID]; isNode {
		return "", false
	}
	name, ok := t.rootNames[orgID]
	return name, ok
}

type internalRenameKey struct{}

// WithInternalRename marks ctx so that the rename of orgID to its internal name passes the username check; only the
// transfer runner sets it (BR-ORG-01-034, contract S44 section 2).
func WithInternalRename(ctx context.Context, orgID int64) context.Context {
	return context.WithValue(ctx, internalRenameKey{}, orgID)
}

// InternalRenameAllowed reports whether ctx carries the marker of orgID and newName is exactly its internal name.
func InternalRenameAllowed(ctx context.Context, orgID int64, newName string) bool {
	id, ok := ctx.Value(internalRenameKey{}).(int64)
	return ok && id == orgID && newName == InternalName(orgID)
}

// WebPath rewrites the user redirect of a top-level group that became a subgroup to its full group path: a web path
// starting with /sg-<id> gets /<full path>; API paths and other owners are unchanged (BR-ORG-01-034).
func WebPath(p string, orgID int64) string {
	rel := strings.TrimPrefix(p, setting.AppSubURL)
	if strings.HasPrefix(rel, "/api/") {
		return p
	}
	full, ok := PathOf(orgID)
	if !ok {
		return p
	}
	head := "/" + InternalName(orgID)
	if !strings.HasPrefix(rel, head) || (len(rel) > len(head) && rel[len(head)] != '/' && rel[len(head)] != '?') {
		return p
	}
	return p[:len(p)-len(rel)] + "/" + full + rel[len(head):]
}

// PathOf is the escaped full path ("g1/g2") of a subgroup; false for others.
func PathOf(orgID int64) (string, bool) { return get().pathOf(orgID) }

// Ancestors lists the parents of a subgroup, parent first, root last; nil when not a subgroup.
func Ancestors(orgID int64) []int64 {
	t := get()
	var res []int64
	for n, ok := t.nodes[orgID]; ok; n, ok = t.nodes[n.ParentID] {
		res = append(res, n.ParentID)
	}
	return res
}

// Depth is the level of a group, 1 when not a subgroup.
func Depth(orgID int64) int {
	if n, ok := get().nodes[orgID]; ok {
		return n.Depth
	}
	return 1
}

// Height is the number of levels below orgID, 0 for a leaf.
func Height(orgID int64) int {
	t := get()
	var h func(id int64) int
	h = func(id int64) int {
		best := 0
		for _, c := range t.children[id] {
			best = max(best, h(c)+1)
		}
		return best
	}
	return h(orgID)
}

// Children lists the direct subgroups of parentID, sorted by lower segment.
func Children(parentID int64) []Node {
	t := get()
	res := make([]Node, 0, len(t.children[parentID]))
	for _, c := range t.children[parentID] {
		res = append(res, *t.nodes[c])
	}
	sort.Slice(res, func(i, j int) bool { return strings.ToLower(res[i].Segment) < strings.ToLower(res[j].Segment) })
	return res
}

// IsSubgroup reports whether orgID has a tree row.
func IsSubgroup(orgID int64) bool {
	_, ok := get().nodes[orgID]
	return ok
}

// HasChild reports whether parentID has a subgroup named segment (case-insensitive).
func HasChild(parentID int64, segment string) bool {
	_, ok := get().children[parentID][strings.ToLower(segment)]
	return ok
}

// FixCloneLink replaces "<owner>/<repo>" (escaped) by "<path>/<repo>" once in each link of a subgroup's repository.
func FixCloneLink(orgID int64, ownerName, repoName string, links ...*string) {
	p, ok := PathOf(orgID)
	if !ok {
		return
	}
	from := url.PathEscape(ownerName) + "/" + url.PathEscape(repoName)
	to := p + "/" + url.PathEscape(repoName)
	for _, l := range links {
		*l = strings.Replace(*l, from, to, 1)
	}
}

// SplitRepoPath splits an SSH repository path at its last "/" into owner path and repository name;
// ok is false without an owner.
func SplitRepoPath(p string) (owner, repo string, ok bool) {
	cut := strings.LastIndex(p, "/")
	return p[:max(cut, 0)], p[cut+1:], cut > 0
}
