// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package registry declares slithub settings and limits and resolves their effective values.
// It holds every stored value in memory; models/slithub/setting fills it.
package registry

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"sync"

	"gitea.dev/modules/slithub/grouptree"
)

type (
	Kind      string
	Type      string
	ScopeKind string
)

const (
	KindLimit  Kind = "limit"
	KindSwitch Kind = "switch"
	KindValue  Kind = "value"

	TypeInt    Type = "int"
	TypeBool   Type = "bool"
	TypeString Type = "string"

	ScopeInstance ScopeKind = "instance"
	ScopeOrg      ScopeKind = "org"
	ScopeRepo     ScopeKind = "repo"
	SourceDefault ScopeKind = "default"
)

// Entry declares one setting or limit.
type Entry struct {
	Key, Unit, Description  string
	Kind                    Kind
	Type                    Type
	Default                 func() any // int64, bool or string
	IniKey                  string     // "[section] KEY" when Default reads app.ini, else ""
	Min, Max                int64      // TypeInt only
	Scopes                  []ScopeKind
	Lockable, Soft, LogOnly bool // Soft false = hard; LogOnly false = enforce
	// OwnerLockable: an owner of an organisation or group may lock the key there for its subgroups. // slithub: BR-REPO-01-009
	OwnerLockable bool     // slithub: BR-REPO-01-009
	RootOnly      bool     // settable only at the scope of a top-level group // slithub: BR-CR-09-001
	AdminOnly     bool     // writes by non-administrators answer 403 rule admin_only (D7, A-12)
	Enum          []string // TypeString only: the allowed values, nil = any (F5 D11)
	// Copied entries are copied into new repositories and resolve without cascade (F10 D2, D4).
	Copied bool
	Check  func(v any) error // extra validation after the type rules; error text "rule <rule>: <text>" (F10 D2)

	// RepoAdmins: administrators of a repository may write the entry at repo scope. // slithub: BR-REPO-07-002
	RepoAdmins bool // slithub: BR-REPO-07-002
}

// AllowsScope reports whether the entry may be stored at scope kind s.
func (e *Entry) AllowsScope(s ScopeKind) bool { return slices.Contains(e.Scopes, s) }

// CanLockAt reports whether the entry may be locked at s: it is lockable and has a scope below s (D4).
func (e *Entry) CanLockAt(s ScopeKind) bool {
	if !e.Lockable {
		return false
	}
	switch s {
	case ScopeInstance:
		return e.AllowsScope(ScopeOrg) || e.AllowsScope(ScopeRepo)
	case ScopeOrg:
		return e.AllowsScope(ScopeRepo) || e.OwnerLockable // slithub: BR-REPO-01-009
	}
	return false
}

// Value is one stored row, decoded.
type Value struct {
	ScopeKind   ScopeKind
	ScopeID     int64
	Key         string
	Value       any
	Locked      bool
	UpdatedBy   int64
	UpdatedUnix int64
}

// Scope is where a value is resolved: instance {instance,0,0}; org {org,orgID,orgID}; repo {repo,repoID,orgID or 0}.
// Groups are the ancestors of OrgID, parent first (F5 D12); their rows are org rows.
type Scope struct {
	Kind      ScopeKind
	ID, OrgID int64
	Groups    []int64
}

// Effective is a resolved value. Row supplies Value (nil for the default); Current is the row at the scope itself.
type Effective struct {
	Value    any
	Source   ScopeKind
	Row      *Value
	Current  *Value
	LockedAt ScopeKind
}

var entries = map[string]*Entry{}

func register(es ...*Entry) {
	for _, e := range es {
		if _, ok := entries[e.Key]; ok {
			panic("slithub registry: duplicate key " + e.Key)
		}
		entries[e.Key] = e
	}
}

// Entries returns every entry sorted by key.
func Entries() []*Entry {
	res := make([]*Entry, 0, len(entries))
	for _, e := range entries {
		res = append(res, e)
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Key < res[j].Key })
	return res
}

// Lookup returns the entry of key.
func Lookup(key string) (*Entry, bool) {
	e, ok := entries[key]
	return e, ok
}

// Validate checks v for entry e at scope kind s (rules type, scope, min, max) and returns it normalised:
// JSON numbers become int64. The error text is "<field>: rule <rule>: <text>".
func Validate(e *Entry, s ScopeKind, v any) (any, error) {
	if s != "" && !e.AllowsScope(s) {
		return nil, fmt.Errorf("scope: rule scope: %s cannot be set at %s scope", e.Key, s)
	}
	switch e.Type {
	case TypeInt:
		var n int64
		switch x := v.(type) {
		case int64:
			n = x
		case int:
			n = int64(x)
		case float64:
			if x != math.Trunc(x) || x < math.MinInt64 || x > math.MaxInt64 {
				return nil, fmt.Errorf("value: rule type: %s needs an integer", e.Key)
			}
			n = int64(x)
		default:
			return nil, fmt.Errorf("value: rule type: %s needs an integer", e.Key)
		}
		if n < e.Min {
			return nil, fmt.Errorf("value: rule min: %s must be at least %d", e.Key, e.Min)
		}
		if n > e.Max {
			return nil, fmt.Errorf("value: rule max: %s must be at most %d", e.Key, e.Max)
		}
		return check(e, n)
	case TypeBool:
		if b, ok := v.(bool); ok {
			return check(e, b)
		}
		return nil, fmt.Errorf("value: rule type: %s needs a boolean", e.Key)
	case TypeString:
		if str, ok := v.(string); ok {
			if e.Enum != nil && !slices.Contains(e.Enum, str) {
				return nil, fmt.Errorf("value: rule enum: %s must be one of %s", e.Key, strings.Join(e.Enum, ", "))
			}
			return check(e, str)
		}
		return nil, fmt.Errorf("value: rule type: %s needs a string", e.Key)
	}
	return nil, fmt.Errorf("value: rule type: %s has unknown type %s", e.Key, e.Type)
}

// check runs e.Check on a type-checked value (F10 D2).
func check(e *Entry, v any) (any, error) {
	if e.Check == nil {
		return v, nil
	}
	if err := e.Check(v); err != nil {
		return nil, fmt.Errorf("value: %w", err)
	}
	return v, nil
}

type cacheKey struct {
	kind ScopeKind
	id   int64
	key  string
}

// shortcut: in-process cache, one node; a shared cache or reload signal when there are more nodes.
var (
	mu    sync.RWMutex
	cache = map[cacheKey]*Value{}
)

// Replace swaps the whole cache.
func Replace(values []Value) {
	m := make(map[cacheKey]*Value, len(values))
	for i := range values {
		v := values[i]
		m[cacheKey{v.ScopeKind, v.ScopeID, v.Key}] = &v
	}
	mu.Lock()
	cache = m
	mu.Unlock()
}

// levels lists the scopes of the chain of s from the top (D3).
func levels(s Scope) []cacheKey {
	ls := []cacheKey{{ScopeInstance, 0, ""}}
	if s.OrgID != 0 && (s.Kind == ScopeOrg || s.Kind == ScopeRepo) {
		for i := len(s.Groups) - 1; i >= 0; i-- { // root first
			ls = append(ls, cacheKey{ScopeOrg, s.Groups[i], ""})
		}
		ls = append(ls, cacheKey{ScopeOrg, s.OrgID, ""})
	}
	if s.Kind == ScopeRepo {
		ls = append(ls, cacheKey{ScopeRepo, s.ID, ""})
	}
	return ls
}

// Resolve gives the effective value of key at s: the first locked row from the top, else the nearest row
// from the bottom, else the default (D3, D4). For a Copied entry an unlocked upper row does not cascade:
// without a lock only the row at s counts (F10 D2, A-18). An unknown key resolves to nil from source default.
func Resolve(key string, s Scope) Effective {
	var eff Effective
	ls := levels(s)
	e, known := Lookup(key)
	copied := known && e.Copied
	mu.RLock()
	var rows []*Value
	for _, l := range ls {
		l.key = key
		rows = append(rows, cache[l])
	}
	mu.RUnlock()

	if last := rows[len(rows)-1]; last != nil && last.ScopeKind == s.Kind {
		eff.Current = last
	}
	for _, r := range rows {
		if r != nil && r.Locked {
			eff.Row, eff.LockedAt = r, r.ScopeKind
			break
		}
	}
	if eff.Row == nil && copied {
		eff.Row = rows[len(rows)-1]
	}
	if eff.Row == nil && !copied {
		for i := len(rows) - 1; i >= 0; i-- {
			if rows[i] != nil {
				eff.Row = rows[i]
				break
			}
		}
	}
	if eff.Row != nil {
		eff.Value, eff.Source = eff.Row.Value, eff.Row.ScopeKind
		return eff
	}
	eff.Source = SourceDefault
	if known {
		eff.Value = e.Default()
	}
	return eff
}

// TrueScopeIDs lists the IDs of the rows of kind whose value of the bool entry key is true (S13 BR-IAM-01-025:
// the organizations that set a switch themselves, for conditions built without resolving every scope).
func TrueScopeIDs(key string, kind ScopeKind) []int64 {
	mu.RLock()
	defer mu.RUnlock()
	var ids []int64
	for k, v := range cache {
		if k.key == key && k.kind == kind && v.Value == true {
			ids = append(ids, k.id)
		}
	}
	return ids
}

// Int is the effective value of an int entry; it panics on an unknown key or a non-int entry (programming error).
func Int(key string, s Scope) int64 {
	e, ok := Lookup(key)
	if !ok || e.Type != TypeInt {
		panic("registry: " + key + " is not an int entry")
	}
	return Resolve(key, s).Value.(int64)
}

// Bool is the effective value of a bool entry; it panics on an unknown key or a non-bool entry (programming error).
func Bool(key string, s Scope) bool {
	e, ok := Lookup(key)
	if !ok || e.Type != TypeBool {
		panic("registry: " + key + " is not a bool entry")
	}
	return Resolve(key, s).Value.(bool)
}

// String is the effective value of a string entry; it panics on an unknown key or a non-string entry (programming error).
func String(key string, s Scope) string {
	e, ok := Lookup(key)
	if !ok || e.Type != TypeString {
		panic("registry: " + key + " is not a string entry")
	}
	return Resolve(key, s).Value.(string)
}

// MaxRepoCreation is the registry's repository creation limit for an owner in upstream terms (0 maps to -1, no limit).
// ok is false while no row resolves, so upstream settings apply (D13).
func MaxRepoCreation(ownerID int64, isOrg bool) (limit int, ok bool) {
	s := Scope{Kind: ScopeInstance}
	if isOrg {
		s = Scope{Kind: ScopeOrg, ID: ownerID, OrgID: ownerID, Groups: grouptree.Ancestors(ownerID)}
	}
	eff := Resolve(KeyRepoMaxCreation, s)
	if eff.Source == SourceDefault {
		return 0, false
	}
	n := eff.Value.(int64)
	if n == 0 {
		return -1, true
	}
	return int(n), true
}
