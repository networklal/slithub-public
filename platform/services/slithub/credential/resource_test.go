// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credential

import (
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/serviceaccount"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	slithub_token "gitea.dev/services/slithub/token"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepareResource(t *testing.T) {
	prepare(t)
	for _, bean := range []any{new(tokenscope.Restriction), new(tokenscope.RestrictionRepo), new(tokenscope.ResourceToken)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	t.Cleanup(test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.org"))
}

func TestNewRestrictedAccessToken(t *testing.T) {
	prepareResource(t)
	ctx := t.Context()
	u2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	bad := &auth_model.AccessToken{UID: 2, Name: "fg-bad", Scope: "read:repository"}
	err := NewRestrictedAccessToken(ctx, u2, bad, nil, "", &tokenscope.Restriction{OwnerID: 2, RepoIDs: []int64{4}})
	assert.ErrorContains(t, err, "rule one_owner")
	unittest.AssertNotExistsBean(t, &auth_model.AccessToken{UID: 2, Name: "fg-bad"})
	good := &auth_model.AccessToken{UID: 2, Name: "fg-good", Scope: "read:repository"}
	in30 := time.Now().Add(30 * 24 * time.Hour)
	require.NoError(t, NewRestrictedAccessToken(ctx, u2, good, &in30, "", &tokenscope.Restriction{OwnerID: 2, RepoIDs: []int64{1}}))
	r, err := tokenscope.GetRestriction(ctx, good.ID)
	require.NoError(t, err)
	assert.Equal(t, []int64{1}, r.RepoIDs)
}

func TestCreateResourceToken(t *testing.T) {
	prepareResource(t)
	t.Cleanup(test.MockVariableValue(&setting.Service.RegisterEmailConfirm, true))
	ctx := t.Context()
	u2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	in30 := time.Now().Add(30 * 24 * time.Hour)
	opts := slithub_token.ResourceTokenOptions{Kind: tokenscope.KindProject, Repo: repo1, Name: "proj", Role: tokenscope.RoleReporter, ExpiresAt: &in30}

	_, err := CreateResourceToken(ctx, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4}), opts)
	assert.ErrorIs(t, err, util.ErrPermissionDenied, "not a repository administrator")
	noExpiry := opts
	noExpiry.ExpiresAt = nil
	_, err = CreateResourceToken(ctx, u2, noExpiry)
	assert.ErrorIs(t, err, util.ErrUnprocessableContent, "expiry required under S15 rules")

	res, err := CreateResourceToken(ctx, u2, opts)
	require.NoError(t, err)
	assert.True(t, res.Bot.IsActive, "active with e-mail confirmation on")
	assert.True(t, res.Bot.IsTypeBot())
	sa, err := serviceaccount.Get(ctx, res.Bot.ID)
	require.NoError(t, err)
	assert.Equal(t, serviceaccount.LevelRepo, sa.Level)
	c := unittest.AssertExistsAndLoadBean(t, &repo_model.Collaboration{RepoID: 1, UserID: res.Bot.ID})
	assert.Equal(t, perm.AccessModeRead, c.Mode)
	r, err := tokenscope.GetRestriction(ctx, res.Token.ID)
	require.NoError(t, err)
	assert.Equal(t, []int64{1}, r.RepoIDs)
	_, err = CreateResourceToken(ctx, u2, opts)
	assert.ErrorIs(t, err, util.ErrAlreadyExist, "taken login")

	org3 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	g, err := CreateResourceToken(ctx, u2, slithub_token.ResourceTokenOptions{Kind: tokenscope.KindGroup, Org: org3, Name: "grp", Role: tokenscope.RoleMaintainer, ExpiresAt: &in30})
	require.NoError(t, err)
	team := unittest.AssertExistsAndLoadBean(t, &organization.Team{ID: g.Row.TeamID})
	assert.Equal(t, perm.AccessModeAdmin, team.AccessMode)
	member, err := organization.IsOrganizationMember(ctx, 3, g.Bot.ID)
	require.NoError(t, err)
	assert.True(t, member)
	list, n, err := slithub_token.ListResourceTokens(ctx, u2, tokenscope.KindGroup, nil, org3, db.ListOptions{})
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	assert.Equal(t, "grp", list[0].TokenName)
}

func TestInventoryResourceTokenTypes(t *testing.T) {
	prepareInventory(t)
	prepareResource(t)
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	u2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	before, _, err := Counts(ctx, admin)
	require.NoError(t, err)
	in30 := time.Now().Add(30 * 24 * time.Hour)
	res, err := CreateResourceToken(ctx, u2, slithub_token.ResourceTokenOptions{Kind: tokenscope.KindProject,
		Repo: unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}), Name: "inv", Role: tokenscope.RoleReporter, ExpiresAt: &in30})
	require.NoError(t, err)
	after, _, err := Counts(ctx, admin)
	require.NoError(t, err)
	assert.EqualValues(t, 1, after["project_token"])
	assert.EqualValues(t, 0, after["group_token"])
	assert.Equal(t, before["access_token"], after["access_token"], "a bot token is not counted twice")
	require.NoError(t, BulkDelete(ctx, admin, BulkOptions{Owner: res.Bot.Name, Types: []string{"project_token"}}))
	unittest.AssertNotExistsBean(t, &auth_model.AccessToken{ID: res.Token.ID})
	unittest.AssertExistsAndLoadBean(t, &auth_model.AccessToken{ID: 3})
}

// TestDropTargetTokensMissingBot (X12-09, BR-IAM-05-013, BR-ORG-01-028 #3): a purge does not stall on a row whose bot
// account is gone; the row is dropped and recorded with the account as #<user id>.
func TestDropTargetTokensMissingBot(t *testing.T) {
	prepareResource(t)
	ctx := t.Context()
	u1 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	row := &tokenscope.ResourceToken{UserID: 99999, Kind: tokenscope.KindProject, RepoID: 1, Role: tokenscope.RoleReporter, CreatedBy: 2}
	require.NoError(t, db.Insert(ctx, row))
	require.NoError(t, DropTargetTokens(ctx, u1, []*tokenscope.ResourceToken{row}, "test"))
	has, err := db.GetEngine(ctx).Where("user_id = ?", 99999).Exist(new(tokenscope.ResourceToken))
	require.NoError(t, err)
	assert.False(t, has, "the row of the missing bot is dropped")
	var events []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Where("action = ?", slithub_token.ActionResourceTokenDrop).Find(&events))
	require.Len(t, events, 1)
	assert.Contains(t, events[0].Metadata, `"#99999"`)
}
