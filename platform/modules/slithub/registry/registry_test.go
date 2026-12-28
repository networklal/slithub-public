// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"gitea.dev/modules/slithub/grouptree"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const k = KeyAuditViewWindowDays

func row(kind ScopeKind, id int64, v int64, locked bool) Value {
	return Value{ScopeKind: kind, ScopeID: id, Key: k, Value: v, Locked: locked}
}

func TestResolveOrder(t *testing.T) {
	t.Cleanup(func() { Replace(nil) })
	repo := Scope{Kind: ScopeRepo, ID: 5, OrgID: 3}

	Replace(nil)
	e := Resolve(k, repo)
	assert.Equal(t, int64(90), e.Value)
	assert.Equal(t, SourceDefault, e.Source)
	assert.Nil(t, e.Current)

	Replace([]Value{row(ScopeInstance, 0, 10, false)})
	assert.Equal(t, ScopeInstance, Resolve(k, repo).Source)

	Replace([]Value{row(ScopeInstance, 0, 10, false), row(ScopeOrg, 3, 20, false)})
	assert.Equal(t, int64(20), Resolve(k, repo).Value)

	Replace([]Value{row(ScopeInstance, 0, 10, false), row(ScopeOrg, 3, 20, false), row(ScopeRepo, 5, 30, false)})
	e = Resolve(k, repo)
	assert.Equal(t, int64(30), e.Value)
	assert.Equal(t, ScopeRepo, e.Source)
	require.NotNil(t, e.Current)
	assert.Empty(t, e.LockedAt)

	// org lock beats the repo row
	Replace([]Value{row(ScopeInstance, 0, 10, false), row(ScopeOrg, 3, 20, true), row(ScopeRepo, 5, 30, false)})
	e = Resolve(k, repo)
	assert.Equal(t, int64(20), e.Value)
	assert.Equal(t, ScopeOrg, e.LockedAt)

	// instance lock beats org and repo rows
	Replace([]Value{row(ScopeInstance, 0, 10, true), row(ScopeOrg, 3, 20, true), row(ScopeRepo, 5, 30, false)})
	e = Resolve(k, repo)
	assert.Equal(t, int64(10), e.Value)
	assert.Equal(t, ScopeInstance, e.LockedAt)
	assert.Equal(t, int64(30), e.Current.Value)

	// a personal repository ignores org rows
	Replace([]Value{row(ScopeOrg, 3, 20, false)})
	assert.Equal(t, SourceDefault, Resolve(k, Scope{Kind: ScopeRepo, ID: 5}).Source)
}

func TestValidate(t *testing.T) {
	e, ok := Lookup(KeyRepoMaxCreation)
	require.True(t, ok)
	v, err := Validate(e, ScopeInstance, float64(5))
	require.NoError(t, err)
	assert.Equal(t, int64(5), v)
	for in, rule := range map[any]string{"5": "rule type", 1.5: "rule type", float64(-1): "rule min", float64(2000000): "rule max"} {
		_, err := Validate(e, ScopeInstance, in)
		assert.ErrorContains(t, err, rule)
	}
	_, err = Validate(e, ScopeRepo, float64(1))
	assert.ErrorContains(t, err, "rule scope")

	for _, e := range Entries() {
		_, err := Validate(e, e.Scopes[0], e.Default())
		assert.NoError(t, err, e.Key)
	}
}

func TestMaxRepoCreation(t *testing.T) {
	t.Cleanup(func() { Replace(nil) })
	Replace(nil)
	_, ok := MaxRepoCreation(1, false)
	assert.False(t, ok)

	Replace([]Value{{ScopeKind: ScopeInstance, Key: KeyRepoMaxCreation, Value: int64(0)}, {ScopeKind: ScopeOrg, ScopeID: 7, Key: KeyRepoMaxCreation, Value: int64(4)}})
	n, ok := MaxRepoCreation(1, false)
	assert.True(t, ok)
	assert.Equal(t, -1, n)
	n, _ = MaxRepoCreation(7, true)
	assert.Equal(t, 4, n)

	// a row on a parent group applies to its subgroup
	grouptree.Replace([]grouptree.Node{{OrgID: 8, ParentID: 7, Segment: "sub", Depth: 2}}, map[int64]string{7: "org7"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	n, _ = MaxRepoCreation(8, true)
	assert.Equal(t, 4, n)
	e, _ := Lookup(KeyRepoMaxCreation)
	assert.Contains(t, e.Description, "counts per group")
}

func TestGroupEntries(t *testing.T) {
	t.Cleanup(func() { Replace(nil) })
	e, _ := Lookup(KeyGroupsSubgroupCreation)
	_, err := Validate(e, ScopeOrg, "admins")
	assert.ErrorContains(t, err, "rule enum")
	v, err := Validate(e, ScopeOrg, GroupsSubgroupOwners)
	assert.NoError(t, err)
	assert.Equal(t, GroupsSubgroupOwners, v)

	// group 3 under root 1 via 2: the nearest group row wins, a lock above wins over it
	s := Scope{Kind: ScopeOrg, ID: 3, OrgID: 3, Groups: []int64{2, 1}}
	assert.Equal(t, GroupsSubgroupMaintainers, Resolve(KeyGroupsSubgroupCreation, s).Value)
	Replace([]Value{{ScopeKind: ScopeOrg, ScopeID: 2, Key: KeyGroupsSubgroupCreation, Value: GroupsSubgroupOwners}})
	eff := Resolve(KeyGroupsSubgroupCreation, s)
	assert.Equal(t, GroupsSubgroupOwners, eff.Value)
	assert.Equal(t, ScopeOrg, eff.Source)
	assert.Nil(t, eff.Current)
	Replace([]Value{
		{ScopeKind: ScopeOrg, ScopeID: 1, Key: KeyGroupsSubgroupCreation, Value: GroupsSubgroupMaintainers, Locked: true},
		{ScopeKind: ScopeOrg, ScopeID: 3, Key: KeyGroupsSubgroupCreation, Value: GroupsSubgroupOwners},
	})
	assert.Equal(t, GroupsSubgroupMaintainers, Resolve(KeyGroupsSubgroupCreation, s).Value)
	assert.Equal(t, int64(20), Int(KeyGroupsMaxDepth, Scope{Kind: ScopeInstance}))
}

// TestRegisterDuplicatePanics: a second registration of one key stops the process (X10-32).
func TestRegisterDuplicatePanics(t *testing.T) {
	t.Cleanup(func() { delete(entries, "x10.dup") })
	e := instanceLimit("x10.dup", "n", "duplicate test", 1, 0, 2)
	register(e)
	assert.PanicsWithValue(t, "slithub registry: duplicate key x10.dup", func() { register(e) })
}

// TestEntriesLoad: the package init registered every key once, including audit.export_max_queued.
func TestEntriesLoad(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range Entries() {
		assert.False(t, seen[e.Key], e.Key)
		seen[e.Key] = true
	}
	assert.Len(t, seen, len(entries))
	_, ok := Lookup(KeyAuditExportMaxQueued)
	assert.True(t, ok)
}
