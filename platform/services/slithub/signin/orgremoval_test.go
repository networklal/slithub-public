// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	slithub_serviceaccount_model "gitea.dev/models/slithub/serviceaccount"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/translation"
	"gitea.dev/modules/util"
	"gitea.dev/services/mailer"
	sender_service "gitea.dev/services/mailer/sender"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func isMember(t *testing.T, orgID, uid int64) bool {
	ok, err := organization.IsOrganizationMember(t.Context(), orgID, uid)
	require.NoError(t, err)
	return ok
}

func TestNoncompliancePermission(t *testing.T) {
	prepareOrgTwoFactor(t)
	ctx := t.Context()
	owner, member, org := load(t, 2), load(t, 4), load(t, 3)
	assert.Equal(t, registry.NoncomplianceBlock, OrgTwoFactorNoncompliance(org.ID), "block is the default")
	assert.ErrorIs(t, SetOrgTwoFactorNoncompliance(ctx, member, org, registry.NoncomplianceRemove), util.ErrPermissionDenied)
	require.NoError(t, SetOrgTwoFactorNoncompliance(ctx, owner, org, registry.NoncomplianceRemove))
	assert.Equal(t, registry.NoncomplianceRemove, OrgTwoFactorNoncompliance(org.ID))
	assert.Equal(t, 1, events(t, slithub_setting.ActionSet))
}

func TestRemoveNoncompliant(t *testing.T) {
	prepareOrgTwoFactor(t)
	ctx := t.Context()
	owner, org := load(t, 2), load(t, 3)
	require.True(t, isMember(t, org.ID, 4))

	// block mode (default): nobody is removed
	require.NoError(t, SetOrgTwoFactor(ctx, owner, org, true, false))
	require.NoError(t, RemoveNoncompliant(ctx, org.ID))
	assert.True(t, isMember(t, org.ID, 4))
	assert.Zero(t, events(t, ActionOrgMemberRemoveTwofactor))

	// remove mode: the member without a second factor goes, the owner stays
	require.NoError(t, SetOrgTwoFactorNoncompliance(ctx, owner, org, registry.NoncomplianceRemove))
	require.NoError(t, RemoveNoncompliant(ctx, org.ID))
	assert.False(t, isMember(t, org.ID, 4))
	assert.True(t, isMember(t, org.ID, 2))
	assert.GreaterOrEqual(t, events(t, ActionOrgMemberRemoveTwofactor), 1)
	require.NoError(t, RemoveNoncompliant(ctx, org.ID)) // a second sweep finds nobody new

	// contract X16 4.4 (X15-21, D-168): org 3 has the owner 2 and the members 4 and 28, none with a second factor
	removeMode := func(t *testing.T) *organization.Organization {
		prepareOrgTwoFactor(t)
		owner, org := load(t, 2), load(t, 3)
		require.NoError(t, SetOrgTwoFactor(t.Context(), owner, org, true, false))
		require.NoError(t, SetOrgTwoFactorNoncompliance(t.Context(), owner, org, registry.NoncomplianceRemove))
		return organization.OrgFromUser(org)
	}
	serviceAccount := func(t *testing.T, uid int64) {
		require.NoError(t, db.Insert(t.Context(), &slithub_serviceaccount_model.ServiceAccount{UserID: uid, Level: "org", OrgID: 3, CreatedBy: 2, CreatedUnix: timeutil.TimeStampNow()}))
	}
	t.Run("BR-GOV-02-004 service accounts and bots are not removed", func(t *testing.T) {
		org := removeMode(t)
		_, err := db.GetEngine(t.Context()).Exec("UPDATE `user` SET type = ? WHERE id = ?", user_model.UserTypeBot, 4)
		require.NoError(t, err)
		serviceAccount(t, 28)
		require.NoError(t, RemoveNoncompliant(t.Context(), org.ID))
		assert.True(t, isMember(t, org.ID, 4), "a bot stays")
		assert.True(t, isMember(t, org.ID, 28), "a service account stays")
		assert.Zero(t, events(t, ActionOrgMemberRemoveTwofactor))
	})
	t.Run("BR-GOV-02-004 mail assertion", func(t *testing.T) {
		org := removeMode(t)
		translation.InitLocales(t.Context())
		var sent []*sender_service.Message
		t.Cleanup(test.MockVariableValue(&setting.MailService, &setting.Mailer{FromEmail: "noreply@example.com"}))
		t.Cleanup(test.MockVariableValue(&mailer.SendAsync, func(msgs ...*sender_service.Message) { sent = append(sent, msgs...) }))
		serviceAccount(t, 28)
		require.NoError(t, RemoveNoncompliant(t.Context(), org.ID))
		require.False(t, isMember(t, org.ID, 4))
		require.Len(t, sent, 1, "one mail, to the removed member only")
		assert.Contains(t, sent[0].To, load(t, 4).Email)
	})
	t.Run("BR-GOV-02-004 directory- and SCIM-owned members are blocked, not removed", func(t *testing.T) {
		org := removeMode(t)
		ctx := t.Context()
		require.NoError(t, slithub_scim_model.Insert(ctx, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindUser, LocalID: 4, ExternalID: "x16-owned", UserName: "user4"}))
		_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, ?, 0, 0)",
			auth_model.LDAP, "x16-ldap", true, true, `{"GroupTeamMap":"{\"cn=devs,ou=groups,dc=example,dc=org\":{\"org3\":[\"team1\"]}}"}`)
		require.NoError(t, err)
		var src int64
		_, err = db.GetEngine(ctx).Table("login_source").Where("name = ?", "x16-ldap").Cols("id").Get(&src)
		require.NoError(t, err)
		_, err = db.GetEngine(ctx).Exec("UPDATE `user` SET login_type = ?, login_source = ? WHERE id = ?", auth_model.LDAP, src, 28)
		require.NoError(t, err)
		require.NoError(t, db.Insert(ctx, &organization.OrgUser{UID: 5, OrgID: org.ID}), "a plain member, removed")

		require.NoError(t, RemoveNoncompliant(ctx, org.ID))
		for _, uid := range []int64{4, 28} {
			assert.True(t, isMember(t, org.ID, uid), "user %d stays a member", uid)
			_, blocked, err := slithub_signin_model.OrgTwoFactorAccess(ctx, org.AsUser(), load(t, uid), true)
			require.NoError(t, err)
			assert.True(t, blocked, "user %d is still blocked", uid)
		}
		assert.False(t, isMember(t, org.ID, 5))
		assert.Equal(t, 1, events(t, ActionOrgMemberRemoveTwofactor), "one event in all")
	})
}

// TestRemovalCandidates: the selection the web confirmation counts and the sweep removes (contract X16c 4.9).
func TestRemovalCandidates(t *testing.T) {
	prepareOrgTwoFactor(t)
	ctx := t.Context()
	org := organization.OrgFromUser(load(t, 3)) // owner 2, members 4 and 28
	_, err := db.GetEngine(ctx).Exec("UPDATE `user` SET type = ? WHERE id = ?", user_model.UserTypeBot, 4)
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &slithub_serviceaccount_model.ServiceAccount{UserID: 28, Level: "org", OrgID: 3, CreatedBy: 2, CreatedUnix: timeutil.TimeStampNow()}))
	for _, uid := range []int64{1, 5, 8, 9} { // 1 site administrator, 5 with TOTP, 8 SCIM-owned, 9 plain
		require.NoError(t, db.Insert(ctx, &organization.OrgUser{UID: uid, OrgID: org.ID}))
	}
	require.NoError(t, db.Insert(ctx, &auth_model.TwoFactor{UID: 5}))
	require.NoError(t, slithub_scim_model.Insert(ctx, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindUser, LocalID: 8, ExternalID: "x16c-owned", UserName: "user8"}))

	got, err := RemovalCandidates(ctx, org)
	require.NoError(t, err)
	ids := make([]int64, 0, len(got))
	for _, u := range got {
		ids = append(ids, u.ID)
	}
	assert.Equal(t, []int64{9}, ids, "only the plain member without a second factor")
	assert.Zero(t, events(t, ActionOrgMemberRemoveTwofactor), "the selection removes nobody")
}
