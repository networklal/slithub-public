// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// The test sits in the external package because ssoadmin imports ssoenforce.
package ssoenforce_test

import (
	"context"
	"testing"
	"time"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/slithub/grouprole"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/services/slithub/ssoadmin"
	"gitea.dev/services/slithub/ssoenforce"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-IAM-03-005: an unlink in one browser ends the SSO keys of every other browser session of the user; a user who
// keeps his link still passes (contract X17 4.3, P13).
func TestUnlinkEndsEverySessionKeys(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	const org3 = int64(3)
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	var keeper *user_model.User
	for id := int64(3); id < 40 && keeper == nil; id++ {
		u, err := user_model.GetUserByID(ctx, id)
		if err != nil || u.IsAdmin || !u.IsIndividual() {
			continue
		}
		if ok, err := grouprole.IsMember(ctx, u, org3); err == nil && ok {
			keeper = u
		}
	}
	require.NotNil(t, keeper, "a second member of org 3")

	_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, ?, 0, 0)",
		auth.SAML, "x17-unlink", true, false, `{"OrgID":3}`)
	require.NoError(t, err)
	var src int64
	_, err = db.GetEngine(ctx).Table("login_source").Where("name = ?", "x17-unlink").Cols("id").Get(&src)
	require.NoError(t, err)
	for _, u := range []*user_model.User{user2, keeper} {
		require.NoError(t, db.Insert(ctx, &user_model.ExternalLoginUser{ExternalID: "x17-" + u.Name, UserID: u.ID, LoginSourceID: src}))
	}
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, org3, 1))
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(func() {
		_ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), org3)
		slithub_ssoenforce_model.ResetCache()
	})

	signedIn := func(u *user_model.User, sid string) session.Store {
		s := session.NewMockMemStore(sid)
		require.NoError(t, ssoenforce.BeginSSO(ctx, s, u, src, time.Time{}))
		return s
	}
	first, second := signedIn(user2, "x17-first"), signedIn(user2, "x17-second")
	third := signedIn(keeper, "x17-third")
	req := func(u *user_model.User, s session.Store) *ssoenforce.Refusal {
		return ssoenforce.Refuse(ctx, ssoenforce.Request{Data: map[string]any{}, Session: s, Doer: u, OwnerID: org3})
	}
	require.Nil(t, req(user2, first), "the first browser passes")
	require.Nil(t, req(user2, second), "the second browser passes")

	require.NoError(t, ssoadmin.Unlink(ctx, user2, src, first))
	assert.NotNil(t, req(user2, first), "the unlinking browser is refused")
	assert.NotNil(t, req(user2, second), "the other browser is refused at its next request")
	assert.Nil(t, req(keeper, third), "a user who keeps his link still passes")
}
