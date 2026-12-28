// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoadmin

import (
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-IAM-06-029: a member inherited from a parent group is revoked at a subgroup.
func TestRevokeInheritedMember(t *testing.T) {
	const sub = 17 // made a subgroup of org3; user 18 owns it, user 4 is in org3 only, user 10 in neither
	setup := func(t *testing.T) (*user_model.User, *auth_model.AccessToken) {
		prepare(t)
		grouptree.Replace([]grouptree.Node{{OrgID: sub, ParentID: org3, Segment: "s", Depth: 2}}, map[int64]string{org3: "org3"}, nil)
		t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
		for _, bean := range []any{new(slithub_ssoenforce_model.Revocation), new(slithub_ssoenforce_model.Authorization), new(auth_model.AccessToken)} {
			_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
			require.NoError(t, err)
		}
		token := &auth_model.AccessToken{UID: 4, Name: "x23c"}
		require.NoError(t, auth_model.NewAccessToken(t.Context(), token))
		authorize(t, 4, sub, token.ID)
		return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 18}), token
	}
	for name, opts := range map[string]RevokeOptions{
		"by name":   {OwnerID: sub, User: "user4", Kind: slithub_ssoenforce_model.KindToken},
		"all users": {OwnerID: sub, AllUsers: true, Kind: slithub_ssoenforce_model.KindToken},
	} {
		t.Run(name, func(t *testing.T) {
			doer, token := setup(t)
			res, err := RevokeAuthorizations(t.Context(), doer, opts)
			require.NoError(t, err)
			assert.EqualValues(t, 1, res.Tokens)
			assert.EqualValues(t, 1, res.Users)
			assert.Zero(t, authCount(t, "owner_id = ?", sub))
			revoked, err := slithub_ssoenforce_model.IsRevoked(t.Context(), []int64{sub}, slithub_ssoenforce_model.KindToken, token.ID, "")
			require.NoError(t, err)
			assert.True(t, revoked)
		})
	}
	t.Run("outsider", func(t *testing.T) {
		doer, _ := setup(t)
		_, err := RevokeAuthorizations(t.Context(), doer, RevokeOptions{OwnerID: sub, User: "user10", Kind: slithub_ssoenforce_model.KindToken})
		assert.ErrorIs(t, err, util.ErrNotExist)
	})
	t.Run("restricted", func(t *testing.T) {
		doer, _ := setup(t)
		require.NoError(t, user_model.UpdateUserCols(t.Context(), &user_model.User{ID: 4, IsRestricted: true}, "is_restricted"))
		_, err := RevokeAuthorizations(t.Context(), doer, RevokeOptions{OwnerID: sub, User: "user4", Kind: slithub_ssoenforce_model.KindToken})
		assert.ErrorIs(t, err, util.ErrNotExist)
		assert.EqualValues(t, 1, authCount(t, "owner_id = ?", sub))
	})
}
