// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// External test package: models/repo imports this package, and the repository table is needed here.
package signin_test

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"

	_ "gitea.dev/models/repo" // registers the repository table

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOrgTwoFactorRepoCondAgreesWithAccess: BR-IAM-01-025 #11 OrgTwoFactorRepoCond agrees with OrgTwoFactorAccess
// for a subgroup, a restricted user, WebAuthn and an owner.
func TestOrgTwoFactorRepoCondAgreesWithAccess(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	load := func(id int64) *user_model.User { return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}) }
	grouptree.Replace([]grouptree.Node{{OrgID: 17, ParentID: 3, Segment: "org17", Depth: 2}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyAuthOrgTwofactorRequired, Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })
	type repoRow struct {
		ID        int64
		OwnerID   int64
		IsPrivate bool
	}
	var repos []repoRow
	require.NoError(t, db.GetEngine(ctx).Table("repository").In("owner_id", 3, 17).Cols("id", "owner_id", "is_private").Find(&repos))
	require.NotEmpty(t, repos)
	for _, uid := range []int64{4, 29, 32, 2} { // subgroup member, restricted, WebAuthn, owner
		u := load(uid)
		var admitted []int64
		require.NoError(t, db.GetEngine(ctx).Table("repository").In("owner_id", 3, 17).And(slithub_signin_model.OrgTwoFactorRepoCond(u)).Cols("id").Find(&admitted))
		var want []int64
		for _, r := range repos {
			mode, blocked, err := slithub_signin_model.OrgTwoFactorAccess(ctx, load(r.OwnerID), u, r.IsPrivate)
			require.NoError(t, err)
			if !blocked || mode > perm.AccessModeNone {
				want = append(want, r.ID)
			}
		}
		assert.ElementsMatch(t, want, admitted, "user %d", uid)
	}
}
