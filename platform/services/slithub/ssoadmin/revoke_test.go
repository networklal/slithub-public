// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoadmin

import (
	"testing"

	asymkey_model "gitea.dev/models/asymkey"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/translation"
	"gitea.dev/modules/util"
	"gitea.dev/services/mailer"
	sender_service "gitea.dev/services/mailer/sender"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRevokeSSOAuthorizationsScopes(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Where("1=1").Delete(new(slithub_ssoenforce_model.Revocation))
	require.NoError(t, err)
	translation.InitLocales(ctx)
	var sent []*sender_service.Message
	t.Cleanup(test.MockVariableValue(&setting.MailService, &setting.Mailer{FromEmail: "noreply@example.com"}))
	t.Cleanup(test.MockVariableValue(&mailer.SendAsync, func(msgs ...*sender_service.Message) { sent = append(sent, msgs...) }))

	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	owners, others := members(t)
	require.NotEmpty(t, owners)
	require.NotEmpty(t, others)
	owner, member := owners[0], others[0]
	tok := &auth_model.AccessToken{UID: member.ID, Name: "s41-svc", Scope: auth_model.AccessTokenScopeReadUser}
	require.NoError(t, auth_model.NewAccessToken(ctx, tok))
	key := &asymkey_model.PublicKey{OwnerID: member.ID, Name: "s41-svc", Fingerprint: "SHA256:s41-svc", Content: "s41-svc", Mode: 1, Type: asymkey_model.KeyTypeUser}
	require.NoError(t, db.Insert(ctx, key))
	authorize(t, member.ID, org3, tok.ID)

	// validation and permission
	_, err = RevokeAuthorizations(ctx, admin, RevokeOptions{User: member.Name, Kind: "gpg"})
	assert.ErrorIs(t, err, util.ErrInvalidArgument)
	_, err = RevokeAuthorizations(ctx, admin, RevokeOptions{User: member.Name, AllUsers: true, Kind: KindAll})
	assert.ErrorContains(t, err, "sso_revoke_target")
	_, err = RevokeAuthorizations(ctx, admin, RevokeOptions{Kind: KindAll})
	assert.ErrorContains(t, err, "sso_revoke_target")
	_, err = RevokeAuthorizations(ctx, owner, RevokeOptions{User: member.Name, Kind: KindAll})
	assert.ErrorIs(t, err, util.ErrPermissionDenied, "instance scope needs a site administrator")
	_, err = RevokeAuthorizations(ctx, member, RevokeOptions{OwnerID: org3, User: owner.Name, Kind: KindAll})
	assert.ErrorIs(t, err, util.ErrPermissionDenied, "a non-owner is refused")
	outsider := pick(t, false)
	_, err = RevokeAuthorizations(ctx, owner, RevokeOptions{OwnerID: org3, User: outsider.Name, Kind: KindAll})
	assert.ErrorIs(t, err, util.ErrNotExist, "an owner may name only a member")
	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, owner.ID, true))
	_, err = RevokeAuthorizations(ctx, owner, RevokeOptions{OwnerID: org3, User: member.Name, Kind: KindAll})
	assert.ErrorContains(t, err, "auditor_class")
	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, owner.ID, false))
	assert.Zero(t, countEvents(t, ActionSSOAuthorizationRevoke))

	// owner on a member: the organisation row, the authorization of org3 gone, the credential kept
	res, err := RevokeAuthorizations(ctx, owner, RevokeOptions{OwnerID: org3, User: member.Name, Kind: slithub_ssoenforce_model.KindToken})
	require.NoError(t, err)
	assert.Positive(t, res.Tokens)
	assert.EqualValues(t, 1, res.Users)
	assert.Zero(t, authCount(t, "user_id = ? AND owner_id = ?", member.ID, org3))
	_, err = auth_model.GetAccessTokenByID(ctx, tok.ID, member.ID)
	require.NoError(t, err, "the token is not deleted")
	assert.EqualValues(t, 1, countEvents(t, ActionSSOAuthorizationRevoke))
	assert.Len(t, sent, 1)

	// instance, one user: both kinds; the token already revoked for org3 is new at instance scope
	res, err = RevokeAuthorizations(ctx, admin, RevokeOptions{User: member.Name, Kind: KindAll})
	require.NoError(t, err)
	assert.Positive(t, res.Tokens)
	assert.Positive(t, res.SSHKeys)
	ok, err := slithub_ssoenforce_model.IsRevoked(ctx, []int64{0}, slithub_ssoenforce_model.KindSSHKey, key.ID, "")
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Len(t, sent, 2)

	// again: nothing new, an event with zero counts, no mail
	res, err = RevokeAuthorizations(ctx, admin, RevokeOptions{User: member.Name, Kind: KindAll})
	require.NoError(t, err)
	assert.Equal(t, RevokeResult{}, res)
	assert.EqualValues(t, 3, countEvents(t, ActionSSOAuthorizationRevoke))
	assert.Len(t, sent, 2)

	// instance, all users
	res, err = RevokeAuthorizations(ctx, admin, RevokeOptions{AllUsers: true, Kind: slithub_ssoenforce_model.KindToken})
	require.NoError(t, err)
	assert.Positive(t, res.Users)
	rows, total, err := ListRevocations(ctx, admin, 0, member.Name, slithub_ssoenforce_model.KindToken, db.ListOptions{Page: 1, PageSize: 10})
	require.NoError(t, err)
	assert.Positive(t, total)
	assert.Equal(t, "instance", rows[0].Unit)
	assert.Equal(t, member.Name, rows[0].User)
	_, _, err = ListRevocations(ctx, member, org3, "", "", db.ListOptions{Page: 1, PageSize: 10})
	assert.ErrorIs(t, err, util.ErrPermissionDenied)

	// the same public key deleted and added again under a new ID cannot be authorized again
	_, err = db.GetEngine(ctx).ID(key.ID).Delete(new(asymkey_model.PublicKey))
	require.NoError(t, err)
	readded := &asymkey_model.PublicKey{OwnerID: member.ID, Name: "s41-svc2", Fingerprint: key.Fingerprint, Content: "s41-svc", Mode: 1, Type: asymkey_model.KeyTypeUser}
	require.NoError(t, db.Insert(ctx, readded))
	_, err = slithub_ssoenforce_model.InsertAuthorization(ctx, &slithub_ssoenforce_model.Authorization{OwnerID: org3, UserID: member.ID, Kind: slithub_ssoenforce_model.KindSSHKey, CredentialID: readded.ID, CreatedBy: member.ID})
	assert.ErrorContains(t, err, "sso_revoked")
}

// pick returns an individual non-administrator that is (or is not) a member of org3.
func pick(t *testing.T, member bool) *user_model.User {
	for id := int64(2); id < 40; id++ {
		u, err := user_model.GetUserByID(t.Context(), id)
		if err != nil || u.IsAdmin || !u.IsIndividual() {
			continue
		}
		var n int64
		n, err = db.GetEngine(t.Context()).Table("org_user").Where("org_id = ? AND uid = ?", org3, id).Count()
		require.NoError(t, err)
		if (n > 0) == member {
			return u
		}
	}
	t.Fatalf("no user with member=%v", member)
	return nil
}
