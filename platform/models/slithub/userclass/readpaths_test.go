// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package userclass

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAuditorPredicateOnlyOnReadPaths scans the platform tree: the auditor predicate and floor are called only on
// the read paths of contract S27 section 4, never on the write paths gated by HasOrgOrUserVisible (D2).
func TestAuditorPredicateOnlyOnReadPaths(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	var predicate, floor []string
	require.NoError(t, filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "node_modules", ".git", "vendor", "public", "web_src", "tests":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if strings.Contains(string(b), "AuditorMayRead(") {
			predicate = append(predicate, rel)
		}
		if strings.Contains(string(b), "AuditorFloor(") {
			floor = append(floor, rel)
		}
		return nil
	}))
	slices.Sort(predicate)
	slices.Sort(floor)
	assert.Equal(t, []string{
		"models/slithub/signin/orgtwofactor.go",
		"models/slithub/userclass/userclass.go",
		"routers/api/v1/org/org.go",
		"services/context/org.go",
		"services/slithub/search/scope.go",
		"services/slithub/ssoenforce/refuse.go",
		"services/slithub/userclass/readonly/readonly.go",
	}, predicate)
	assert.Equal(t, []string{"models/slithub/signin/orgtwofactor.go", "models/slithub/userclass/userclass.go"}, floor)
	for _, f := range []string{
		"services/slithub/collab/collab.go", "services/slithub/group/group.go", "services/slithub/groupdeletion/groupdeletion.go",
		"services/slithub/setting/setting.go", "services/slithub/signin/orgtwofactor.go", "models/organization/org.go",
	} {
		b, err := os.ReadFile(filepath.Join(root, f))
		require.NoError(t, err, f)
		assert.NotContains(t, string(b), "userclass", f)
	}
	assertRefusalDisclosureOnly(t, filepath.Join(root, "services", "slithub", "ssoenforce"))
}

// assertRefusalDisclosureOnly pins the one caller of the predicate in the refusal gate (contract S47 amendment r7):
// AuditorMayRead is called once, in mayKnow, and mayKnow is called once, to conceal a refusal of the address check.
func assertRefusalDisclosureOnly(t *testing.T, dir string) {
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	require.NoError(t, err)

	fset := token.NewFileSet()
	var predicateRefs, gateRefs []*ast.Ident
	imports := map[string]map[string]string{} // file name -> local name -> import path
	funcs := map[string]*ast.FuncDecl{}
	for _, p := range files {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		require.NoError(t, err)

		base := filepath.Base(p)
		imports[base] = map[string]string{}
		for _, spec := range f.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			require.NoError(t, err)
			name := path[strings.LastIndex(path, "/")+1:]
			if spec.Name != nil {
				name = spec.Name.Name
			}
			if path == "gitea.dev/models/slithub/userclass" {
				require.NotEqual(t, ".", name, "%s: a dot import hides the predicate", base)
			}
			imports[base][name] = path
		}

		declared := map[*ast.Ident]bool{}
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil {
				declared[fn.Name] = true
				funcs[base+":"+fn.Name.Name] = fn
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && !declared[id] {
				switch id.Name {
				case "AuditorMayRead":
					predicateRefs = append(predicateRefs, id)
				case "mayKnow":
					gateRefs = append(gateRefs, id)
				}
			}
			return true
		})
	}
	require.Len(t, predicateRefs, 1, "references to AuditorMayRead")
	require.Len(t, gateRefs, 1, "references to mayKnow")

	// isCallOf reports whether e calls name of the imported package path, as written in refuse.go.
	isCallOf := func(e ast.Expr, path, name string) (*ast.Ident, bool) {
		call, ok := e.(*ast.CallExpr)
		if !ok {
			return nil, false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return nil, false
		}
		pkg, ok := sel.X.(*ast.Ident)
		return sel.Sel, ok && sel.Sel.Name == name && imports["refuse.go"][pkg.Name] == path
	}

	mayKnow := funcs["refuse.go:mayKnow"]
	require.NotNil(t, mayKnow, "mayKnow in refuse.go")
	var called bool
	ast.Inspect(mayKnow.Body, func(n ast.Node) bool {
		if e, ok := n.(ast.Expr); ok {
			if id, ok := isCallOf(e, "gitea.dev/models/slithub/userclass", "AuditorMayRead"); ok && id == predicateRefs[0] {
				called = true
			}
		}
		return true
	})
	assert.True(t, called, "AuditorMayRead is called inside mayKnow")

	refuse := funcs["refuse.go:Refuse"]
	require.NotNil(t, refuse, "Refuse in refuse.go")
	require.NotEmpty(t, refuse.Body.List)
	address, ok := refuse.Body.List[0].(*ast.IfStmt)
	require.True(t, ok, "the address check stands first in Refuse")
	_, ok = isCallOf(address.Cond, "gitea.dev/services/slithub/ipallow", "Refused")
	require.True(t, ok, "the address check stands first in Refuse")
	var concealing bool
	for _, s := range address.Body.List {
		check, ok := s.(*ast.IfStmt)
		if ok && types.ExprString(check.Cond) == "r.Conceal && !mayKnow(ctx, r)" &&
			check.Cond.Pos() <= gateRefs[0].Pos() && gateRefs[0].End() <= check.Cond.End() {
			concealing = true
		}
	}
	assert.True(t, concealing, "mayKnow is called only to conceal a refusal of the address check")
}

// TestClassWriteGuardCallers pins the source files that define or call the auditor write guard
// (X11a section 4.4 and S47 amendment r8), including the S51 incoming mail reply check.
func TestClassWriteGuardCallers(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	var callers []string
	require.NoError(t, filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "node_modules", ".git", "vendor", "public", "web_src", "tests":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if s := string(b); strings.Contains(s, "ReadOnlyByClass(") || strings.Contains(s, "RefuseClassWrite(") {
			rel, _ := filepath.Rel(root, p)
			callers = append(callers, filepath.ToSlash(rel))
		}
		return nil
	}))
	slices.Sort(callers)
	assert.Equal(t, []string{
		"routers/api/v1/api.go",
		"routers/api/v1/slithub/repodeletion.go",
		"routers/private/hook_pre_receive.go",
		"services/context/repo.go",
		"services/mailer/incoming/slithub_reply.go",
		"services/slithub/changerequest/changerequest.go",
		"services/slithub/repository/repository.go",
		"services/slithub/userclass/readonly/readonly.go",
	}, callers)
}
