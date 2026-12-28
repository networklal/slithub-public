// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTargetedPrefixesCarryAssignment (adv[6]): every route of api.go under a targeted prefix runs the assignment that
// checks its target, on the route line or on the closing line of an enclosing group; otherwise the route gate admits
// a restricted token to a route that checks nothing.
func TestTargetedPrefixesCarryAssignment(t *testing.T) {
	src, err := os.ReadFile("../api.go")
	require.NoError(t, err)
	repoGo, err := os.ReadFile("../repo/repo.go")
	require.NoError(t, err)
	assignment := map[string]string{
		"/repos/{username}/{reponame}":        "repoAssignment()",
		"/user/starred/{username}/{reponame}": "repoAssignment()",
		"/orgs/{org}":                         "orgAssignment(",
		"/teams/{teamid}":                     "orgAssignment(",
		"/packages/{username}":                "context.PackageAssignmentAPI()",
	}
	allowed := map[string]bool{"/repos/{username}/{reponame}/actions/artifacts/{artifact_id}/zip/raw": true} // signed link, X11a 4.7
	for _, p := range targetedPrefixes {
		if p == "/repositories/{id}" {
			assert.Contains(t, string(repoGo), "RepoRefusal(", "/repositories/{id} checks its repository in repo.go")
			continue
		}
		require.NotEmpty(t, assignment[p], "no assignment known for %s", p)
	}

	groupRe := regexp.MustCompile(`m\.Group\("([^"]*)"`)
	routeRe := regexp.MustCompile(`m\.(Get|Post|Put|Patch|Delete|Combo|Any|Methods)\("([^"]*)"`)
	type frame struct {
		path    string
		isGroup bool
		start   int
		end     string // closing line, set on pop
	}
	type item struct {
		path  string
		line  int
		text  string
		chain []*frame // enclosing groups, innermost last
	}
	var stack []*frame
	var items []item
	enclosing := func() []*frame {
		var out []*frame
		for _, f := range stack {
			if f.isGroup {
				out = append(out, f)
			}
		}
		return out
	}
	joined := func() string {
		var b strings.Builder
		for _, f := range stack {
			if f.isGroup {
				b.WriteString(f.path)
			}
		}
		return b.String()
	}
	for i, line := range strings.Split(string(src), "\n") {
		trim := strings.TrimSpace(line)
		code, _, _ := strings.Cut(trim, "//")
		code = strings.TrimSpace(code)
		if strings.HasPrefix(code, "}") && len(stack) > 0 {
			stack[len(stack)-1].end = trim
			stack = stack[:len(stack)-1]
		}
		if m := routeRe.FindStringSubmatch(code); m != nil && !strings.HasPrefix(code, "}") {
			items = append(items, item{path: joined() + m[2], line: i + 1, text: trim, chain: enclosing()})
		}
		if strings.HasSuffix(code, "{") {
			f := &frame{start: i + 1}
			if m := groupRe.FindStringSubmatch(code); m != nil {
				f.path, f.isGroup = m[1], true
				items = append(items, item{path: joined() + m[1], line: i + 1, text: trim, chain: append(enclosing(), f)})
			}
			stack = append(stack, f)
		}
	}
	require.Empty(t, stack, "unbalanced braces in api.go")

	for p, want := range assignment {
		matched := false
		for _, it := range items {
			if it.path != p && !strings.HasPrefix(it.path, p+"/") || allowed[it.path] {
				continue
			}
			matched = true
			ok := strings.Contains(it.text, want)
			for _, f := range it.chain {
				ok = ok || strings.Contains(f.end, want)
			}
			assert.True(t, ok, "api.go:%d %s (under %s) runs no %s", it.line, it.path, p, want)
		}
		assert.True(t, matched, "no route of api.go matches the targeted prefix %s", p)
	}
}
