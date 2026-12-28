// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"testing"

	"gitea.dev/models/perm"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"

	_ "gitea.dev/models/organization" // registers team, team_user and org_user for grouprole.IsOwner

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func orgRows(t *testing.T, rows ...registry.Value) {
	registry.Replace(rows)
	t.Cleanup(func() { registry.Replace(nil) })
}

func orgRow(orgID int64, key string, v bool) registry.Value {
	return registry.Value{ScopeKind: registry.ScopeOrg, ScopeID: orgID, Key: key, Value: v}
}

func TestOrgTwoFactorAccess(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	load := func(id int64) *user_model.User { return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}) }
	org3, org17 := load(3), load(17)
	admin, owner, member, enrolled := load(1), load(2), load(4), load(24)
	check := func(org, u *user_model.User, private bool) (perm.AccessMode, bool) {
		mode, blocked, err := OrgTwoFactorAccess(ctx, org, u, private)
		require.NoError(t, err)
		return mode, blocked
	}

	orgRows(t)
	_, blocked := check(org3, member, true)
	assert.False(t, blocked, "no switch: not blocked")

	orgRows(t, orgRow(3, registry.KeyAuthOrgTwofactorRequired, true))
	mode, blocked := check(org3, member, true)
	assert.True(t, blocked)
	assert.Equal(t, perm.AccessModeNone, mode, "private repository: none")
	mode, blocked = check(org3, member, false)
	assert.True(t, blocked)
	assert.Equal(t, perm.AccessModeRead, mode, "public repository: read")
	for _, u := range []*user_model.User{enrolled, owner, admin} {
		_, blocked = check(org3, u, true)
		assert.False(t, blocked, "user %d is not blocked", u.ID)
	}
	_, blocked = check(member, member, true)
	assert.False(t, blocked, "a user-owned repository is never blocked")

	orgRows(t, orgRow(3, registry.KeyAuthOrgTwofactorSecureOnly, true))
	_, blocked = check(org3, member, true)
	assert.True(t, blocked, "secure-only alone blocks")

	grouptree.Replace([]grouptree.Node{{OrgID: 17, ParentID: 3, Segment: "org17", Depth: 2}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	orgRows(t, orgRow(3, registry.KeyAuthOrgTwofactorRequired, true), orgRow(17, registry.KeyAuthOrgTwofactorRequired, false))
	_, blocked = check(org17, member, true)
	assert.True(t, blocked, "an ancestor's switch blocks in the subgroup; the subgroup's false does not lift it")
	required, _, by := OrgTwoFactorPolicy(17)
	assert.True(t, required)
	assert.Equal(t, []int64{3}, by)
}
