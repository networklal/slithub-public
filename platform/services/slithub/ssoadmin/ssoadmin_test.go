// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoadmin

import (
	"context"
	"fmt"
	"testing"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/slithub/grouprole"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	"gitea.dev/models/slithub/serviceaccount"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/slithub/tokenscope"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	"gitea.dev/services/slithub/ssoenforce"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const org3 = 3

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(slithub_ssoenforce_model.ResetCache)
}

func countEvents(t *testing.T, action audit_model.Action) int64 {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

// members of org3 split into owners and others (fixtures)
func members(t *testing.T) (owners, others []*user_model.User) {
	var uids []int64
	require.NoError(t, db.GetEngine(t.Context()).Table("org_user").Where("org_id = ?", org3).Cols("uid").Find(&uids))
	for _, id := range uids {
		u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
		ok, err := grouprole.IsOwner(t.Context(), u, org3)
		require.NoError(t, err)
		if ok {
			owners = append(owners, u)
		} else {
			others = append(others, u)
		}
	}
	require.NotEmpty(t, owners)
	require.GreaterOrEqual(t, len(others), 2)
	return owners, others
}

func removeRow(ctx context.Context, org *organization.Organization, u *user_model.User) error {
	_, err := db.GetEngine(ctx).Where("org_id = ? AND uid = ?", org.ID, u.ID).Delete(new(organization.OrgUser))
	return err
}

func TestSetEnforcement(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	owners, others := members(t)
	owner := owners[0]

	_, err := SetEnforcement(ctx, others[0], org3, true, removeRow)
	assert.ErrorIs(t, err, util.ErrPermissionDenied, "a member who is not an owner")
	_, err = SetEnforcement(ctx, owner, 0, true, removeRow)
	assert.ErrorIs(t, err, util.ErrPermissionDenied, "the instance needs a site administrator")

	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, owner.ID, true))
	_, err = SetEnforcement(ctx, owner, org3, true, removeRow)
	assert.ErrorContains(t, err, "auditor_class")
	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, owner.ID, false))

	scim := others[0] // a SCIM-provisioned member keeps the membership
	require.NoError(t, slithub_scim_model.Insert(ctx, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindUser, LocalID: scim.ID}))
	gone := others[1]
	teams, err := organization.GetUserOrgTeams(ctx, org3, gone.ID)
	require.NoError(t, err)

	removed, err := SetEnforcement(ctx, owner, org3, true, removeRow)
	require.NoError(t, err)
	assert.Equal(t, len(others)-1, removed)
	assert.EqualValues(t, 1, countEvents(t, ActionSSOEnforceSet))
	assert.EqualValues(t, removed, countEvents(t, ActionSSOMemberRemove))
	for _, u := range []*user_model.User{owner, scim} {
		ok, err := organization.IsOrganizationMember(ctx, org3, u.ID)
		require.NoError(t, err)
		assert.True(t, ok, "kept: %s", u.Name)
	}
	ok, _ := organization.IsOrganizationMember(ctx, org3, gone.ID)
	assert.False(t, ok)
	r, err := slithub_ssoenforce_model.TakeRemoval(ctx, org3, gone.ID)
	require.NoError(t, err)
	require.NotNil(t, r)
	assert.Len(t, r.Teams(), len(teams), "the removal records the team IDs")
	assert.True(t, slithub_ssoenforce_model.AnyEnforced(ctx))

	_, err = SetEnforcement(ctx, owner, org3, false, removeRow)
	require.NoError(t, err)
	assert.False(t, slithub_ssoenforce_model.AnyEnforced(ctx))
	assert.EqualValues(t, 2, countEvents(t, ActionSSOEnforceSet))
}

func TestAuthorize(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	owners, others := members(t)
	owner, member := owners[0], others[0]
	tok := func(u *user_model.User) int64 {
		at := &auth_model.AccessToken{UID: u.ID, Name: "s33-" + u.Name}
		require.NoError(t, auth_model.NewAccessToken(ctx, at))
		return at.ID
	}
	ownerTok, memberTok := tok(owner), tok(member)

	_, err := Authorize(ctx, owner, org3, slithub_ssoenforce_model.KindToken, memberTok)
	assert.ErrorIs(t, err, util.ErrNotExist, "another user's credential")
	_, err = Authorize(ctx, member, org3, slithub_ssoenforce_model.KindToken, memberTok)
	assert.ErrorIs(t, err, util.ErrPermissionDenied, "no SSO session and not an owner")

	created, err := Authorize(ctx, owner, org3, slithub_ssoenforce_model.KindToken, ownerTok)
	require.NoError(t, err)
	assert.True(t, created)
	created, err = Authorize(ctx, owner, org3, slithub_ssoenforce_model.KindToken, ownerTok)
	require.NoError(t, err)
	assert.False(t, created, "a duplicate adds no row")
	assert.EqualValues(t, 1, countEvents(t, ActionSSOAuthorize))

	require.NoError(t, Revoke(ctx, owner, org3, slithub_ssoenforce_model.KindToken, ownerTok))
	assert.EqualValues(t, 1, countEvents(t, ActionSSODeauthorize))
	assert.ErrorIs(t, Revoke(ctx, owner, org3, slithub_ssoenforce_model.KindToken, ownerTok), util.ErrNotExist)
}

func TestRejoin(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	key := registry.KeySSOEnforceRetentionDays // the window this test measures, set here and restored (A-88)
	prev := registry.Resolve(key, instance).Current
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: key, Value: int64(90)}})
	t.Cleanup(func() {
		if prev != nil {
			registry.Replace([]registry.Value{*prev})
		} else {
			registry.Replace(nil)
		}
	})
	_, others := members(t)
	u := others[0]
	teams, err := organization.FindOrgTeams(ctx, org3)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(teams), 2)
	a, b := teams[0].ID, teams[1].ID

	var added []int64
	add := func(_ context.Context, t *organization.Team, _ *user_model.User) error {
		added = append(added, t.ID)
		return nil
	}
	require.NoError(t, Rejoin(ctx, org3, a, u, add), "no row: no-op")
	assert.Empty(t, added)

	require.NoError(t, slithub_ssoenforce_model.InsertRemoval(ctx, org3, u.ID, []int64{a, b}, 1))
	require.NoError(t, Rejoin(ctx, org3, a, u, add))
	assert.Equal(t, []int64{b}, added, "inside the window the other recorded team comes back")
	assert.EqualValues(t, 1, countEvents(t, ActionSSOMemberRestore))

	added = nil
	require.NoError(t, slithub_ssoenforce_model.InsertRemoval(ctx, org3, u.ID, []int64{a, b}, 1))
	_, err = db.GetEngine(ctx).Exec("UPDATE slithub_sso_removal SET removed_unix = removed_unix - 91*86400 WHERE user_id = ?", u.ID)
	require.NoError(t, err)
	require.NoError(t, Rejoin(ctx, org3, a, u, add))
	assert.Empty(t, added, "outside the window nothing is restored")
	r, err := slithub_ssoenforce_model.TakeRemoval(ctx, org3, u.ID)
	require.NoError(t, err)
	assert.Nil(t, r, "the row is deleted")
}

func TestRevokeInvalidKind(t *testing.T) {
	prepare(t)
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	err := Revoke(t.Context(), user2, org3, "gpg", 1)
	assert.ErrorIs(t, err, util.ErrInvalidArgument, "BR-IAM-03-008 an unknown kind answers 422")
	assert.ErrorContains(t, err, "sso_kind")
	assert.EqualValues(t, 0, countEvents(t, ActionSSODeauthorize))
}

func samlSource(t *testing.T, name string, orgID int64) int64 {
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, ?, 0, 0)",
		auth_model.SAML, name, true, false, fmt.Sprintf(`{"OrgID":%d}`, orgID))
	require.NoError(t, err)
	var id int64
	_, err = db.GetEngine(ctx).Table("login_source").Where("name = ?", name).Cols("id").Get(&id)
	require.NoError(t, err)
	return id
}

func authorize(t *testing.T, uid, owner, cred int64) {
	_, err := slithub_ssoenforce_model.InsertAuthorization(t.Context(), &slithub_ssoenforce_model.Authorization{OwnerID: owner, UserID: uid, Kind: slithub_ssoenforce_model.KindToken, CredentialID: cred, CreatedBy: uid})
	require.NoError(t, err)
}

func authCount(t *testing.T, cond string, args ...any) int64 {
	n, err := db.GetEngine(t.Context()).Where(cond, args...).Count(new(slithub_ssoenforce_model.Authorization))
	require.NoError(t, err)
	return n
}

func TestUnlinkedDeletesAuthorizations(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	src := samlSource(t, "x13-unlink", org3)
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, org3, 1))
	t.Cleanup(func() { _ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), org3) })
	authorize(t, user2.ID, org3, 9301)
	require.NoError(t, slithub_ssoenforce_model.UpsertSession(ctx, user2.ID, src, 1<<40))

	require.NoError(t, Unlinked(ctx, user2, src))
	assert.EqualValues(t, 0, authCount(t, "user_id = ? AND owner_id = ?", user2.ID, org3), "BR-IAM-03-005 the unlink drops the authorizations")
	assert.EqualValues(t, 1, countEvents(t, ActionSSODeauthorize))
	active, err := slithub_ssoenforce_model.ActiveSession(ctx, user2.ID, []int64{src}, 0)
	require.NoError(t, err)
	assert.False(t, active, "the SSO session row of the source is gone")

	require.NoError(t, Unlinked(ctx, user2, src))
	assert.EqualValues(t, 1, countEvents(t, ActionSSODeauthorize), "nothing left: no event")
}

func TestDisableEnforcementDeletesAuthorizations(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	owners, _ := members(t)
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, org3, 1))
	authorize(t, owners[0].ID, org3, 9302)
	_, err := SetEnforcement(ctx, owners[0], org3, false, removeRow)
	require.NoError(t, err)
	assert.EqualValues(t, 0, authCount(t, "owner_id = ?", org3), "BR-IAM-03-005 turning enforcement off drops every authorization of the unit")
}

// TestUnlinkedInOneTransaction: BR-IAM-03-005 the identity unlink removes the link and what it gave in one
// transaction and clears the SSO keys of the current session only when they name that source (contract X16 4.2 (c)).
func TestUnlinkedInOneTransaction(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	src := samlSource(t, "x16-unlink", org3)
	link := func() {
		require.NoError(t, db.Insert(ctx, &user_model.ExternalLoginUser{ExternalID: "x16-ext", UserID: user2.ID, LoginSourceID: src}))
	}
	linked := func() bool {
		has, err := db.GetEngine(ctx).Exist(&user_model.ExternalLoginUser{UserID: user2.ID, LoginSourceID: src})
		require.NoError(t, err)
		return has
	}
	ssoSess := func(source int64) session.Store {
		s := session.NewMockMemStore(fmt.Sprintf("x16-%d", source))
		require.NoError(t, s.Set(session.KeySlithubSSOUID, user2.ID))
		require.NoError(t, s.Set(session.KeySlithubSSOSource, source))
		require.NoError(t, s.Set(session.KeySlithubSSOUntil, int64(1<<40)))
		return s
	}
	link()
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, org3, 1))
	t.Cleanup(func() { _ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), org3) })
	authorize(t, user2.ID, org3, 9311)
	require.NoError(t, slithub_ssoenforce_model.UpsertSession(ctx, user2.ID, src, 1<<40))

	// a failing Unlinked: an active SAML source whose cfg cannot be read makes the serving-source lookup fail
	_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, ?, 0, 0)",
		auth_model.SAML, "x16-broken", true, false, `{not json`)
	require.NoError(t, err)
	sess := ssoSess(src)
	require.Error(t, Unlink(ctx, user2, src, sess))
	assert.True(t, linked(), "the link stays when Unlinked fails")
	assert.Equal(t, src, sess.Get(session.KeySlithubSSOSource), "the keys stay when Unlink fails")
	_, err = db.GetEngine(ctx).Exec("DELETE FROM login_source WHERE name = ?", "x16-broken")
	require.NoError(t, err)

	other := ssoSess(src + 1000)
	require.NoError(t, Unlink(ctx, user2, src, other))
	assert.False(t, linked())
	assert.EqualValues(t, 0, authCount(t, "user_id = ? AND owner_id = ?", user2.ID, org3))
	active, err := slithub_ssoenforce_model.ActiveSession(ctx, user2.ID, []int64{src}, 0)
	require.NoError(t, err)
	assert.False(t, active)
	assert.Equal(t, src+1000, other.Get(session.KeySlithubSSOSource), "a session of another source keeps its keys")

	link()
	sess = ssoSess(src)
	require.NoError(t, Unlink(ctx, user2, src, sess))
	assert.Nil(t, sess.Get(session.KeySlithubSSOSource))
	assert.Nil(t, sess.Get(session.KeySlithubSSOUID))
	assert.Nil(t, sess.Get(session.KeySlithubSSOUntil))
}

// TestEnforcementKeepsBots: the bot of a token (service account row) stays a member and is not bound
// (BR-REPO-03-029 Rule 3); a plain bot is bound and removed like a person (BR-IAM-03-007 Rule 1); the group token bot
// of a removed creator goes with the creator.
func TestEnforcementKeepsBots(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	owners, others := members(t)
	person := others[0]
	bot := func(id, createdBy int64) *user_model.User {
		require.NoError(t, user_model.UpdateUserCols(ctx, &user_model.User{ID: id, Type: user_model.UserTypeBot}, "type"))
		require.NoError(t, db.Insert(ctx, &organization.OrgUser{UID: id, OrgID: org3}))
		if createdBy != 0 {
			require.NoError(t, serviceaccount.Insert(ctx, &serviceaccount.ServiceAccount{UserID: id, Level: serviceaccount.LevelOrg, OrgID: org3, CreatedBy: createdBy}))
			require.NoError(t, tokenscope.InsertResourceToken(ctx, &tokenscope.ResourceToken{UserID: id, Kind: tokenscope.KindGroup, Role: "write", OrgID: org3, CreatedBy: createdBy}))
		}
		return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
	}
	kept, orphan, plain := bot(5, owners[0].ID), bot(8, person.ID), bot(9, 0)

	for name, c := range map[string]struct {
		u     *user_model.User
		bound bool
	}{"a token bot": {kept, false}, "a plain bot": {plain, true}, "a person": {person, true}} {
		bound, err := ssoenforce.Binds(ctx, c.u, org3)
		require.NoError(t, err)
		assert.Equal(t, c.bound, bound, name)
	}

	_, err := SetEnforcement(ctx, owners[0], org3, true, removeRow)
	require.NoError(t, err)
	for name, c := range map[string]struct {
		u      *user_model.User
		member bool
	}{"the bot of a kept creator": {kept, true}, "the bot of a removed creator": {orphan, false}, "a plain bot": {plain, false}, "a person without identity": {person, false}} {
		ok, err := organization.IsOrganizationMember(ctx, org3, c.u.ID)
		require.NoError(t, err)
		assert.Equal(t, c.member, ok, name)
	}
}

// TestEnforcementJudgesCreatorPerGroup: a group token bot goes when its creator, owner or not, member or not, leaves
// the group of the token (BR-IAM-03-007, BR-REPO-03-029 Rule 3). Root P is org3, S is org17 below it.
func TestEnforcementJudgesCreatorPerGroup(t *testing.T) {
	const sub = 17
	for _, enforced := range []int64{org3, sub} {
		t.Run(fmt.Sprint("enforce ", enforced), func(t *testing.T) {
			prepare(t)
			ctx := t.Context()
			grouptree.Replace([]grouptree.Node{{OrgID: sub, ParentID: org3, Segment: "s", Depth: 2}}, map[int64]string{org3: "org3"}, nil)
			t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
			_, others := members(t)
			maintainer, subOwner := others[0], others[1] // both are direct members of P only, before the next lines
			_, err := db.GetEngine(ctx).Where("org_id = ?", sub).Delete(new(organization.OrgUser))
			require.NoError(t, err)
			team := &organization.Team{OrgID: sub, LowerName: "owners-s", Name: "owners-s", AccessMode: perm.AccessModeOwner}
			require.NoError(t, db.Insert(ctx, team))
			require.NoError(t, db.Insert(ctx, &organization.TeamUser{OrgID: sub, TeamID: team.ID, UID: subOwner.ID}))
			require.NoError(t, db.Insert(ctx, &organization.OrgUser{UID: subOwner.ID, OrgID: sub}))
			src := samlSource(t, "t3fix-creator", org3) // a unit is served by the sources of its root
			linked := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 10})
			require.NoError(t, db.Insert(ctx, &organization.OrgUser{UID: linked.ID, OrgID: org3}))
			require.NoError(t, db.Insert(ctx, &user_model.ExternalLoginUser{ExternalID: "t3fix", UserID: linked.ID, LoginSourceID: src}))
			bot := func(id, createdBy int64) int64 {
				require.NoError(t, user_model.UpdateUserCols(ctx, &user_model.User{ID: id, Type: user_model.UserTypeBot}, "type"))
				require.NoError(t, db.Insert(ctx, &organization.OrgUser{UID: id, OrgID: sub}))
				require.NoError(t, serviceaccount.Insert(ctx, &serviceaccount.ServiceAccount{UserID: id, Level: serviceaccount.LevelOrg, OrgID: sub, CreatedBy: createdBy}))
				require.NoError(t, tokenscope.InsertResourceToken(ctx, &tokenscope.ResourceToken{UserID: id, Kind: tokenscope.KindGroup, Role: "write", OrgID: sub, CreatedBy: createdBy}))
				return id
			}
			inherited, owned, identified := bot(5, maintainer.ID), bot(8, subOwner.ID), bot(9, linked.ID)
			admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})

			_, err = SetEnforcement(ctx, admin, enforced, true, removeRow)
			require.NoError(t, err)
			for id, want := range map[int64]bool{inherited: false, owned: true, identified: true} {
				ok, err := organization.IsOrganizationMember(ctx, sub, id)
				require.NoError(t, err)
				assert.Equal(t, want, ok, "bot %d", id)
			}
		})
	}
}
