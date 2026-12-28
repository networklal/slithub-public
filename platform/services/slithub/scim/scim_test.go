// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package scim

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	slithub_erasure_model "gitea.dev/models/slithub/erasure"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	"gitea.dev/models/slithub/serviceaccount"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	org_service "gitea.dev/services/org"
	repo_service "gitea.dev/services/repository"
	"gitea.dev/services/slithub/adminflag"
	"gitea.dev/services/slithub/adminflag/adminflagtest"
	slithub_erasure "gitea.dev/services/slithub/erasure"
	user_service "gitea.dev/services/user"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T) *user_model.User {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	t.Cleanup(test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.org"))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	t.Cleanup(func() { registry.Replace(nil) })
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
}

func scimUser(name, email string) *structs.SlithubSCIMUser {
	return &structs.SlithubSCIMUser{UserName: name, DisplayName: "Disp " + name, Emails: []structs.SlithubSCIMEmail{{Value: email, Primary: true}}}
}

func TestCreateLinksByEmail(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	plain := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	_, _, err := CreateUser(ctx, plain, scimUser("x", "x@example.com"))
	assert.ErrorContains(t, err, "permission denied")

	out, linked, err := CreateUser(ctx, admin, scimUser("other-user2", "user2@example.com"))
	require.NoError(t, err)
	assert.True(t, linked)
	assert.Equal(t, "2", out.ID)
	unittest.AssertNotExistsBean(t, &user_model.User{LowerName: "other-user2"})
	assert.True(t, slithub_scim_model.IsSCIMUser(ctx, 2))
	unittest.AssertExistsAndLoadBean(t, &audit_model.Event{Action: ActionUserLink})

	out, linked, err = CreateUser(ctx, admin, scimUser("new.person", "new.person@example.org"))
	require.NoError(t, err)
	assert.False(t, linked)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{LowerName: "new-person"})
	assert.True(t, u.IsActive, "D17: no confirmation step")
	assert.Equal(t, "Disp new.person", u.FullName)
	assert.Equal(t, "new.person", out.UserName)
	unittest.AssertExistsAndLoadBean(t, &audit_model.Event{Action: ActionUserCreate})
}

func TestDeprovisionKeepsAccount(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	// user2 owns repositories and belongs to org3; the e-mail match links it
	_, _, err := CreateUser(ctx, admin, scimUser("user2", "user2@example.com"))
	require.NoError(t, err)
	require.NoError(t, Deprovision(ctx, admin, 2))
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	assert.False(t, u.IsActive)
	assert.True(t, u.ProhibitLogin)
	m, err := slithub_scim_model.Get(ctx, slithub_scim_model.KindUser, 2)
	require.NoError(t, err)
	assert.Positive(t, int64(m.DeprovisionedUnix))
	unittest.AssertExistsAndLoadBean(t, &audit_model.Event{Action: ActionUserDeprovision})
	// a second call is a no-op without an event
	require.NoError(t, Deprovision(ctx, admin, 2))
	assert.Equal(t, 1, unittest.GetCount(t, &audit_model.Event{Action: ActionUserDeprovision}))
	assert.Empty(t, slithub_scim_model.KeepDeprovisioned(ctx, []*user_model.User{u}), "H9: the purge keeps the account")
}

func TestReinstateRestoresProhibit(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	out, _, err := CreateUser(ctx, admin, scimUser("back", "back@example.org"))
	require.NoError(t, err)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{LowerName: "back"})
	require.NoError(t, Deprovision(ctx, admin, u.ID))
	active := true
	in := scimUser("back", "back@example.org")
	in.Active = &active
	got, err := ReplaceUser(ctx, admin, u.ID, in)
	require.NoError(t, err)
	assert.Equal(t, out.ID, got.ID)
	assert.True(t, *got.Active)
	u = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: u.ID})
	assert.True(t, u.IsActive)
	assert.False(t, u.ProhibitLogin)
	unittest.AssertExistsAndLoadBean(t, &audit_model.Event{Action: ActionUserReinstate})
}

func TestGenerateTokenRevokesOld(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	first, err := GenerateToken(ctx, admin)
	require.NoError(t, err)
	require.NotEmpty(t, first)
	sa := unittest.AssertExistsAndLoadBean(t, &user_model.User{LowerName: AccountName})
	assert.True(t, sa.IsTypeBot())
	assert.True(t, sa.IsAdmin)
	assert.True(t, slithub_scim_model.IsTokenAccount(ctx, sa.ID))
	row, err := slithub_scim_model.TokenRow(ctx)
	require.NoError(t, err)
	oldID := row.TokenID

	second, err := GenerateToken(ctx, admin)
	require.NoError(t, err)
	assert.NotEqual(t, first, second)
	rec, err := slithub_credential_model.GetTokenRecord(ctx, oldID)
	require.NoError(t, err)
	assert.Positive(t, int64(rec.RevokedUnix))
	row, err = slithub_scim_model.TokenRow(ctx)
	require.NoError(t, err)
	assert.NotEqual(t, oldID, row.TokenID)
	tok, err := auth_model.GetAccessTokenByID(ctx, row.TokenID, sa.ID)
	require.NoError(t, err)
	assert.Equal(t, auth_model.AccessTokenScopeWriteAdmin, tok.Scope)
	p, err := Panel(ctx, admin)
	require.NoError(t, err)
	assert.True(t, p.HasToken)
	assert.Equal(t, second[len(second)-8:], p.LastEight)
	assert.Equal(t, 2, unittest.GetCount(t, &audit_model.Event{Action: ActionTokenGenerate}))

	// D2: a user that is not the SCIM account holding the name is refused
	_, err = db.GetEngine(ctx).Where("kind = ?", slithub_scim_model.KindToken).Delete(new(slithub_scim_model.Mapping))
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).ID(sa.ID).Cols("type").Update(&user_model.User{Type: user_model.UserTypeIndividual})
	require.NoError(t, err)
	_, err = GenerateToken(ctx, admin)
	assert.ErrorContains(t, err, "rule account_name")
}

// D2: an org-level service account holding the SCIM name (an org owner can create one) is never promoted
func TestGenerateTokenRefusesOrgLevelAccount(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	bot := &user_model.User{Name: AccountName, LowerName: AccountName, Email: AccountName + "@noreply.example.org", Type: user_model.UserTypeBot, IsActive: true}
	require.NoError(t, db.Insert(ctx, bot))
	require.NoError(t, serviceaccount.Insert(ctx, &serviceaccount.ServiceAccount{UserID: bot.ID, Level: serviceaccount.LevelOrg, OrgID: 3, CreatedBy: 2, CreatedUnix: 1}))
	_, err := GenerateToken(ctx, admin)
	var se *Error
	require.True(t, errors.As(err, &se))
	assert.Equal(t, http.StatusConflict, se.Status)
	assert.ErrorContains(t, err, "rule account_name")
	bot = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: bot.ID})
	assert.False(t, bot.IsAdmin)
	assert.Equal(t, 0, unittest.GetCount(t, &audit_model.Event{Action: ActionTokenGenerate}))
}

// R8, D18: setting externalId on an existing mapping is audited in one transaction
func TestLinkSetsExternalIDAudited(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	_, _, err := CreateUser(ctx, admin, scimUser("user2", "user2@example.com"))
	require.NoError(t, err)
	in := scimUser("user2", "user2@example.com")
	in.ExternalID = "ext-2"
	_, linked, err := CreateUser(ctx, admin, in)
	require.NoError(t, err)
	assert.True(t, linked)
	m, err := slithub_scim_model.Get(ctx, slithub_scim_model.KindUser, 2)
	require.NoError(t, err)
	assert.Equal(t, "ext-2", m.ExternalID)
	unittest.AssertExistsAndLoadBean(t, &audit_model.Event{Action: ActionUserUpdate})
	// S24 linking an externalId records scim_user_update with before external_id empty and after the new value (X11-37)
	ev := groupEvents(t, ActionUserUpdate)
	require.Len(t, ev, 1)
	assert.Empty(t, ev[0]["before"].(map[string]any)["external_id"])
	assert.Equal(t, "ext-2", ev[0]["after"].(map[string]any)["external_id"])
}

func TestGroupMembers(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	a, _, err := CreateUser(ctx, admin, scimUser("ga", "ga@example.org"))
	require.NoError(t, err)
	_, err = CreateGroup(ctx, admin, &structs.SlithubSCIMGroup{DisplayName: "org3/nosuch"})
	assert.ErrorContains(t, err, "rule team_exists")
	g, err := CreateGroup(ctx, admin, &structs.SlithubSCIMGroup{DisplayName: "org3/team1", Members: []structs.SlithubSCIMMember{{Value: a.ID}}})
	require.NoError(t, err)
	assert.Equal(t, "2", g.ID)
	ua := unittest.AssertExistsAndLoadBean(t, &user_model.User{LowerName: "ga"})
	is, err := organization.IsTeamMember(ctx, 3, 2, ua.ID)
	require.NoError(t, err)
	assert.True(t, is)
	_, err = CreateGroup(ctx, admin, &structs.SlithubSCIMGroup{DisplayName: "org3/team1"})
	assert.ErrorContains(t, err, "rule unique")
	_, err = CreateGroup(ctx, admin, &structs.SlithubSCIMGroup{DisplayName: "org3/owners", Members: []structs.SlithubSCIMMember{{Value: "2"}}})
	assert.ErrorContains(t, err, "rule mapped_user")

	_, err = PatchGroup(ctx, admin, 2, []structs.SlithubSCIMPatchOp{{Op: "remove", Path: `members[value eq "` + a.ID + `"]`}})
	require.NoError(t, err)
	is, err = organization.IsTeamMember(ctx, 3, 2, ua.ID)
	require.NoError(t, err)
	assert.False(t, is)
	require.NoError(t, DeleteGroup(ctx, admin, 2))
	unittest.AssertExistsAndLoadBean(t, &organization.Team{ID: 2})
	_, err = GetGroup(ctx, admin, 2)
	assert.ErrorContains(t, err, "rule exists")
}

func TestIsManagedByDomain(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	assert.False(t, IsManaged(ctx, u))
	assert.False(t, FeatureDisabled(ctx, u, setting.UserFeatureChangeFullName))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySCIMVerifiedDomains, Value: "other.test,Example.com"}})
	assert.True(t, IsManaged(ctx, u))
	assert.True(t, FeatureDisabled(ctx, u, setting.UserFeatureChangeUsername))
	assert.True(t, DisabledFeatures(ctx, u).Contains(setting.UserFeatureChangeFullName))
	assert.False(t, setting.Admin.UserDisabledFeatures.Contains(setting.UserFeatureChangeFullName), "upstream set unchanged")
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	assert.False(t, IsManaged(ctx, org))
}

// groupEvents returns the metadata of the audit events of action, oldest first.
func groupEvents(t *testing.T, action audit_model.Action) []map[string]any {
	var events []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", action).OrderBy("id").Find(&events))
	out := make([]map[string]any, 0, len(events))
	for _, e := range events {
		assert.NotContains(t, e.Metadata, "display_name", "no display name in %s (S24 D18)", action)
		m := map[string]any{}
		require.NoError(t, json.Unmarshal([]byte(e.Metadata), &m))
		m["actor_id"] = e.ActorID
		out = append(out, m)
	}
	return out
}

// TestReplaceGroupRecordsExternalIDChange: BR-IAM-03-018 a SCIM PUT /Groups/{id} with a new externalId records an
// audit event with before and after (contract X11a section 4.2).
func TestReplaceGroupRecordsExternalIDChange(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	g, err := CreateGroup(ctx, admin, &structs.SlithubSCIMGroup{DisplayName: "org3/team1", ExternalID: "x11a-old"})
	require.NoError(t, err)
	_, err = ReplaceGroup(ctx, admin, 2, &structs.SlithubSCIMGroup{DisplayName: g.DisplayName, ExternalID: "x11a-new"})
	require.NoError(t, err)
	ev := groupEvents(t, ActionGroupUpdate)
	require.Len(t, ev, 1)
	assert.Equal(t, "x11a-old", ev[0]["before"].(map[string]any)["external_id"])
	assert.Equal(t, "x11a-new", ev[0]["after"].(map[string]any)["external_id"])
	assert.EqualValues(t, 1, ev[0]["actor_id"])

	_, err = ReplaceGroup(ctx, admin, 2, &structs.SlithubSCIMGroup{DisplayName: g.DisplayName, ExternalID: "x11a-new"})
	require.NoError(t, err)
	assert.Len(t, groupEvents(t, ActionGroupUpdate), 1, "an unchanged externalId records nothing")
}

// TestLoadGroupTeamGoneRecordsUnlink: a link whose team is gone is dropped with a scim_group_unlink event (reason
// team_gone) in one transaction (contract X11a section 4.2).
func TestLoadGroupTeamGoneRecordsUnlink(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	_, err := CreateGroup(ctx, admin, &structs.SlithubSCIMGroup{DisplayName: "org3/team1", ExternalID: "x11a-gone"})
	require.NoError(t, err)
	team := unittest.AssertExistsAndLoadBean(t, &organization.Team{ID: 2})
	require.NoError(t, org_service.DeleteTeam(ctx, team))
	_, err = GetGroup(ctx, admin, 2)
	assert.ErrorContains(t, err, "rule exists")
	m, err := slithub_scim_model.Get(ctx, slithub_scim_model.KindGroup, 2)
	require.NoError(t, err)
	assert.Nil(t, m, "the mapping row is gone")
	ev := groupEvents(t, ActionGroupUnlink)
	require.Len(t, ev, 1)
	assert.Equal(t, "team_gone", ev[0]["reason"])
	assert.Equal(t, "x11a-gone", ev[0]["before"].(map[string]any)["external_id"])
}

func linkAdminTeams(on bool) {
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySCIMLinkAdminTeams, Value: on}})
}

// TestSCIMGroupRefusesAdminTeams (X11-27, D-81): Owners and admin teams are not linked or changed unless
// scim.link_admin_teams; GET and DELETE of an existing link stay.
func TestSCIMGroupRefusesAdminTeams(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	_, err := CreateGroup(ctx, admin, &structs.SlithubSCIMGroup{DisplayName: "org3/owners"})
	assert.ErrorContains(t, err, "rule admin_team")
	var se *Error
	require.True(t, errors.As(err, &se))
	assert.Equal(t, http.StatusForbidden, se.Status)
	linkAdminTeams(true)
	_, err = CreateGroup(ctx, admin, &structs.SlithubSCIMGroup{DisplayName: "org3/owners"})
	require.NoError(t, err)
	registry.Replace(nil)

	_, err = CreateGroup(ctx, admin, &structs.SlithubSCIMGroup{DisplayName: "org3/team1"})
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Exec("UPDATE team SET authorize = 3 WHERE id = 2") // test only, ID-scoped
	require.NoError(t, err)
	_, err = ReplaceGroup(ctx, admin, 2, &structs.SlithubSCIMGroup{DisplayName: "org3/team1"})
	assert.ErrorContains(t, err, "rule admin_team")
	_, err = PatchGroup(ctx, admin, 2, []structs.SlithubSCIMPatchOp{{Op: "remove", Path: "members"}})
	assert.ErrorContains(t, err, "rule admin_team")
	_, err = GetGroup(ctx, admin, 2)
	require.NoError(t, err)
	require.NoError(t, DeleteGroup(ctx, admin, 2))
}

// TestSCIMLinkRefusesAdminAndOtherSource (X11-27, D-82): the e-mail match does not link a site administrator or an
// account of another sign-in source.
func TestSCIMLinkRefusesAdminAndOtherSource(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	_, _, err := CreateUser(ctx, admin, scimUser("user1", "user1@example.com"))
	assert.ErrorContains(t, err, "rule linkable")
	var se *Error
	require.True(t, errors.As(err, &se))
	assert.Equal(t, http.StatusConflict, se.Status)
	assert.False(t, slithub_scim_model.IsSCIMUser(ctx, 1))

	// shortcut: the fixtures hold no login_source row; mayManage reads only the column
	_, err = db.GetEngine(ctx).ID(4).Cols("login_source").Update(&user_model.User{LoginSource: 77}) // test only
	require.NoError(t, err)
	_, _, err = CreateUser(ctx, admin, scimUser("user4", "user4@example.com"))
	assert.ErrorContains(t, err, "rule linkable")
	assert.False(t, slithub_scim_model.IsSCIMUser(ctx, 4))
}

// TestSCIMDeprovisionRefusesAdmin (X11-27, D-82): a mapped user promoted later is not deprovisioned.
func TestSCIMDeprovisionRefusesAdmin(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	_, _, err := CreateUser(ctx, admin, scimUser("user2", "user2@example.com"))
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).ID(2).Cols("is_admin").Update(&user_model.User{IsAdmin: true}) // test only
	require.NoError(t, err)
	assert.ErrorContains(t, Deprovision(ctx, admin, 2), "rule linkable")
	assert.True(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}).IsActive)
}

// TestSCIMReplaceGroupKeepsLocalMembers (X11-26): PUT and PATCH remove only SCIM-mapped members.
func TestSCIMReplaceGroupKeepsLocalMembers(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	a, _, err := CreateUser(ctx, admin, scimUser("ga", "ga@example.org"))
	require.NoError(t, err)
	_, err = CreateGroup(ctx, admin, &structs.SlithubSCIMGroup{DisplayName: "org3/team1", Members: []structs.SlithubSCIMMember{{Value: a.ID}}})
	require.NoError(t, err)
	ua := unittest.AssertExistsAndLoadBean(t, &user_model.User{LowerName: "ga"})
	_, err = ReplaceGroup(ctx, admin, 2, &structs.SlithubSCIMGroup{DisplayName: "org3/team1"})
	require.NoError(t, err)
	is, err := organization.IsTeamMember(ctx, 3, 2, ua.ID)
	require.NoError(t, err)
	assert.False(t, is)
	is, err = organization.IsTeamMember(ctx, 3, 2, 2)
	require.NoError(t, err)
	assert.True(t, is, "the local member stays")
	_, err = PatchGroup(ctx, admin, 2, []structs.SlithubSCIMPatchOp{{Op: "remove", Path: "members"}})
	require.NoError(t, err)
	is, err = organization.IsTeamMember(ctx, 3, 2, 2)
	require.NoError(t, err)
	assert.True(t, is, "the local member stays after a remove without value")
}

// TestSCIMUserNameNotInAudit: BR-IAM-03-015 a SCIM userName that is an e-mail address is not written to the audit
// event (X11-07, S24 D18).
func TestSCIMUserNameNotInAudit(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	out, _, err := CreateUser(ctx, admin, scimUser("mail.person@example.org", "mp@example.org"))
	require.NoError(t, err)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{Email: "mp@example.org"})
	_, err = UpdateUser(ctx, admin, u.ID, []structs.SlithubSCIMPatchOp{{Op: "replace", Path: "userName", Value: json.RawMessage(`"other.mail@example.org"`)}})
	require.NoError(t, err)
	_, err = CreateGroup(ctx, admin, &structs.SlithubSCIMGroup{DisplayName: "org3/team1", Members: []structs.SlithubSCIMMember{{Value: out.ID}}})
	require.NoError(t, err)
	require.NoError(t, DeleteGroup(ctx, admin, 2))

	var events []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Find(&events))
	require.NotEmpty(t, events)
	for _, e := range events {
		assert.NotContains(t, e.Metadata, "@example.org", "event %s", e.Action)
		assert.NotContains(t, e.Metadata, "org3/team1", "event %s", e.Action)
	}
	ev := groupEvents(t, ActionUserUpdate)
	require.NotEmpty(t, ev)
	assert.Equal(t, true, ev[len(ev)-1]["after"].(map[string]any)["user_name_changed"])
}

// TestGenerateTokenPromotesThroughApply (X11-25, D-84): the Bot is promoted through adminflag.Apply once.
func TestGenerateTokenPromotesThroughApply(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	_, err := GenerateToken(ctx, admin)
	require.NoError(t, err)
	sa := unittest.AssertExistsAndLoadBean(t, &user_model.User{LowerName: AccountName})
	assert.True(t, sa.IsAdmin)
	assert.Equal(t, 1, unittest.GetCount(t, &audit_model.Event{Action: adminflag.ActionUserPromote}))
	_, err = GenerateToken(ctx, admin)
	require.NoError(t, err)
	assert.Equal(t, 1, unittest.GetCount(t, &audit_model.Event{Action: adminflag.ActionUserPromote}))

	// X17f: the administrator lock comes before the account and changes nothing in the result
	old, err := slithub_scim_model.TokenRow(ctx)
	require.NoError(t, err)
	require.NoError(t, adminflagtest.Behind(t, nil, func() error { _, err := GenerateToken(ctx, admin); return err }))
	row, err := slithub_scim_model.TokenRow(ctx)
	require.NoError(t, err)
	assert.Equal(t, sa.ID, row.LocalID)
	assert.NotEqual(t, old.TokenID, row.TokenID)
	assert.True(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: sa.ID}).IsAdmin)
	assert.Equal(t, 1, unittest.GetCount(t, &audit_model.Event{Action: adminflag.ActionUserPromote}))
	assert.Equal(t, 3, unittest.GetCount(t, &audit_model.Event{Action: ActionTokenGenerate}))
}

// TestSCIMHoldOrders (X17f 4.6, BR-IAM-03-017): a deletion request, a deprovisioning and an administrator may hold one
// sign-in block together; the sign-in opens exactly when the last of them lets go.
func TestSCIMHoldOrders(t *testing.T) {
	ctx := t.Context()
	start := func(t *testing.T) (doer, u *user_model.User) {
		adminflagtest.Reset(t)
		doer = adminflagtest.Account(t, "doer", true)
		_, _, err := CreateUser(ctx, doer, scimUser("holder", "holder@example.org"))
		require.NoError(t, err)
		return doer, unittest.AssertExistsAndLoadBean(t, &user_model.User{LowerName: "holder"})
	}
	block := func(t *testing.T, u *user_model.User, blocked bool) {
		t.Helper()
		require.NoError(t, user_service.UpdateAuth(ctx, adminflagtest.Reload(t, u.ID), &user_service.UpdateAuthOptions{ProhibitLogin: optional.Some(blocked)}))
	}

	// submit, cancel, deprovision, reinstate: every order in which each end follows its start
	for _, order := range []string{"scdr", "sdcr", "sdrc", "dscr", "dsrc", "drsc"} {
		for at := -1; at <= len(order); at++ {
			steps := order
			if at >= 0 {
				steps = order[:at] + "b" + order[at:] // the block of an administrator
			}
			t.Run(steps, func(t *testing.T) {
				doer, u := start(t)
				holders := map[rune]bool{}
				var request int64
				for i, step := range steps {
					switch step {
					case 's':
						r, err := slithub_erasure.Submit(ctx, doer, slithub_erasure.SubmitOptions{Kind: slithub_erasure_model.KindDelete, UserID: u.ID})
						require.NoError(t, err)
						request, holders['s'] = r.ID, true
					case 'c':
						_, err := slithub_erasure.Cancel(ctx, doer, request)
						require.NoError(t, err)
						delete(holders, 's')
					case 'd':
						require.NoError(t, Deprovision(ctx, doer, u.ID))
						holders['d'] = true
					case 'r':
						require.NoError(t, Reinstate(ctx, doer, u.ID))
						delete(holders, 'd')
					case 'b':
						block(t, u, true)
						holders['b'] = true
					}
					assert.Equal(t, len(holders) > 0, adminflagtest.Reload(t, u.ID).ProhibitLogin, "after step %d", i+1)
				}
				assert.True(t, adminflagtest.Reload(t, u.ID).IsActive)
			})
		}
	}

	t.Run("an older build", func(t *testing.T) {
		doer, u := start(t)
		require.NoError(t, Deprovision(ctx, doer, u.ID))
		m, err := slithub_scim_model.Get(ctx, slithub_scim_model.KindUser, u.ID)
		require.NoError(t, err)
		require.False(t, m.PriorProhibitLogin)
		r := &slithub_erasure_model.Request{Kind: slithub_erasure_model.KindDelete, SubjectType: slithub_erasure_model.SubjectUser, UserID: u.ID, State: slithub_erasure_model.StatePending}
		require.NoError(t, slithub_erasure_model.Insert(ctx, r))

		_, err = slithub_erasure.Cancel(ctx, doer, r.ID)
		require.NoError(t, err)
		assert.True(t, adminflagtest.Reload(t, u.ID).ProhibitLogin, "after the cancel")
		require.NoError(t, Reinstate(ctx, doer, u.ID))
		got := adminflagtest.Reload(t, u.ID)
		assert.True(t, got.IsActive)
		assert.True(t, got.ProhibitLogin, "after the reinstatement")
		assert.Equal(t, slithub_erasure_model.HoldUnknown, adminflagtest.Requests(t, u.ID)[0].LoginHold)

		adminflagtest.SetCols(t, u.ID, &user_model.User{IsAdmin: true}, "is_admin")
		adminflagtest.Refused(t, adminflag.RefuseLastAdmin(ctx, doer), doer.ID, "the blocked account does not count")
		require.NoError(t, user_service.UpdateAuth(ctx, adminflagtest.Reload(t, u.ID), &user_service.UpdateAuthOptions{MustChangePassword: optional.Some(false)}))
		assert.True(t, adminflagtest.Reload(t, u.ID).ProhibitLogin, "an edit that says nothing about the block")
		block(t, u, false)
		assert.False(t, adminflagtest.Reload(t, u.ID).ProhibitLogin)
		require.NoError(t, adminflag.RefuseLastAdmin(ctx, doer), "the account counts")
	})

	for name, c := range map[string]struct {
		deprovisioned bool
		call          func(doer *user_model.User, id int64) error
		rejects       int
	}{
		"Deprovision": {false, func(doer *user_model.User, id int64) error { return Deprovision(ctx, doer, id) }, 0},
		"Reinstate":   {true, func(doer *user_model.User, id int64) error { return Reinstate(ctx, doer, id) }, 1},
	} {
		t.Run("promoted while "+name+" waits", func(t *testing.T) {
			doer, u := start(t)
			if c.deprovisioned {
				require.NoError(t, Deprovision(ctx, doer, u.ID))
			}
			before, mapping := adminflagtest.Reload(t, u.ID), unittest.AssertExistsAndLoadBean(t, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindUser, LocalID: u.ID})
			err := adminflagtest.Behind(t, func(ctx context.Context) error { return adminflagtest.Promote(ctx, adminflagtest.Copy(before)) },
				func() error { return c.call(doer, u.ID) })
			var e *Error
			require.ErrorAs(t, err, &e)
			assert.Equal(t, http.StatusConflict, e.Status)
			got := adminflagtest.Reload(t, u.ID)
			assert.True(t, got.IsAdmin)
			assert.Equal(t, before.IsActive, got.IsActive)
			assert.Equal(t, before.ProhibitLogin, got.ProhibitLogin)
			assert.Equal(t, mapping, unittest.AssertExistsAndLoadBean(t, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindUser, LocalID: u.ID}))
			assert.Equal(t, c.rejects, unittest.GetCount(t, &audit_model.Event{Action: ActionUserReject}))
			adminflagtest.Events(t, map[string]int64{"user_promote": 1, "user:status:admin": 1})
		})
	}
}

// TestSCIMReinstateKeepsAdminDeactivation (X11-32): an administrator's deactivation before the deprovisioning stays.
func TestSCIMReinstateKeepsAdminDeactivation(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	_, _, err := CreateUser(ctx, admin, scimUser("back2", "back2@example.org"))
	require.NoError(t, err)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{LowerName: "back2"})
	require.NoError(t, user_service.UpdateUser(ctx, u, &user_service.UpdateOptions{IsActive: optional.Some(false)}))
	require.NoError(t, Deprovision(ctx, admin, u.ID))
	active := true
	in := scimUser("back2", "back2@example.org")
	in.Active = &active
	_, err = ReplaceUser(ctx, admin, u.ID, in)
	require.NoError(t, err)
	assert.False(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: u.ID}).IsActive)
	m, err := slithub_scim_model.Get(ctx, slithub_scim_model.KindUser, u.ID)
	require.NoError(t, err)
	assert.Zero(t, m.DeprovisionedUnix)
}

// TestManagedFeaturesLifecycle (X11-35, D-85): a managed user may not delete the account or change the primary
// e-mail.
func TestManagedFeaturesLifecycle(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySCIMVerifiedDomains, Value: "example.org"}})
	_, _, err := CreateUser(ctx, admin, scimUser("lc", "lc@example.org"))
	require.NoError(t, err)
	m := unittest.AssertExistsAndLoadBean(t, &user_model.User{LowerName: "lc"})
	assert.True(t, FeatureDisabled(ctx, m, setting.UserFeatureDeletion))
	assert.True(t, PrimaryEmailLocked(ctx, m))
	u2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	assert.False(t, FeatureDisabled(ctx, u2, setting.UserFeatureDeletion))
	assert.False(t, PrimaryEmailLocked(ctx, u2))
	assert.False(t, setting.Admin.UserDisabledFeatures.Contains(setting.UserFeatureDeletion), "upstream set unchanged")
}

// TestSCIMRefusesRewriteOfAdminOrForeignAccount (X12-01, A-138, D-82; BR-IAM-03-016 #2, BR-IAM-03-017 #3): the IdP
// cannot rename, re-mail or reinstate a site administrator or an account of another sign-in source; other fields
// still change and each refusal is recorded without the submitted value.
func TestSCIMRefusesRewriteOfAdminOrForeignAccount(t *testing.T) {
	admin := prepare(t)
	ctx := t.Context()
	conflict := func(err error) {
		t.Helper()
		var se *Error
		require.True(t, errors.As(err, &se), "%v", err)
		assert.Equal(t, http.StatusConflict, se.Status)
		assert.Equal(t, "uniqueness", se.Type)
		assert.Contains(t, se.Detail, "rule linkable")
	}
	newUser := func(name string) *user_model.User {
		_, _, err := CreateUser(ctx, admin, scimUser(name, name+"@example.org"))
		require.NoError(t, err)
		return unittest.AssertExistsAndLoadBean(t, &user_model.User{LowerName: name})
	}

	// (a) a SCIM user promoted to site administrator
	a := newUser("x12a")
	a.IsAdmin = true
	require.NoError(t, user_model.UpdateUserCols(ctx, a, "is_admin"))
	_, err := UpdateUser(ctx, admin, a.ID, []structs.SlithubSCIMPatchOp{{Op: "replace", Path: "userName", Value: json.RawMessage(`"x12a-new-name"`)}})
	conflict(err)
	assert.Equal(t, "x12a", unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: a.ID}).Name)
	m, err := slithub_scim_model.Get(ctx, slithub_scim_model.KindUser, a.ID)
	require.NoError(t, err)
	assert.Equal(t, "x12a", m.UserName)
	_, err = UpdateUser(ctx, admin, a.ID, []structs.SlithubSCIMPatchOp{{Op: "replace", Path: "emails", Value: json.RawMessage(`[{"value":"x12a-new@example.org","primary":true}]`)}})
	conflict(err)
	assert.Equal(t, "x12a@example.org", unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: a.ID}).Email)
	_, err = UpdateUser(ctx, admin, a.ID, []structs.SlithubSCIMPatchOp{{Op: "replace", Path: "name.formatted", Value: json.RawMessage(`"X12 Full"`)}})
	require.NoError(t, err, "other fields still change")
	assert.Equal(t, "X12 Full", unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: a.ID}).FullName)

	// (b) a SCIM user of another sign-in source; shortcut: mayManage reads only the column (as TestSCIMLinkRefusesAdminAndOtherSource)
	b := newUser("x12b")
	b.LoginSource = 77
	require.NoError(t, user_model.UpdateUserCols(ctx, b, "login_source"))
	in := scimUser("x12b", "x12b-new@example.org")
	in.DisplayName = "X12 New Display"
	_, err = ReplaceUser(ctx, admin, b.ID, in)
	conflict(err)
	b = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: b.ID})
	assert.Equal(t, "x12b@example.org", b.Email)
	assert.Equal(t, "Disp x12b", b.FullName, "a refused PUT writes nothing")

	// (c) a deprovisioned SCIM user promoted later is not reinstated
	c := newUser("x12c")
	require.NoError(t, Deprovision(ctx, admin, c.ID))
	c = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: c.ID})
	c.IsAdmin = true
	require.NoError(t, user_model.UpdateUserCols(ctx, c, "is_admin"))
	conflict(Reinstate(ctx, admin, c.ID))
	m, err = slithub_scim_model.Get(ctx, slithub_scim_model.KindUser, c.ID)
	require.NoError(t, err)
	assert.NotZero(t, m.DeprovisionedUnix)

	// (d) control: a normal SCIM user is renamed and re-mailed
	d := newUser("x12d")
	_, err = UpdateUser(ctx, admin, d.ID, []structs.SlithubSCIMPatchOp{
		{Op: "replace", Path: "userName", Value: json.RawMessage(`"x12d-renamed"`)},
		{Op: "replace", Path: "emails", Value: json.RawMessage(`"x12d-new@example.org"`)},
	})
	require.NoError(t, err)
	assert.Equal(t, "x12d-new@example.org", unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: d.ID}).Email)

	ev := groupEvents(t, ActionUserReject)
	require.Len(t, ev, 4)
	refused := []string{}
	for _, e := range ev {
		after := e["after"].(map[string]any)
		assert.Equal(t, "linkable", after["rule"])
		refused = append(refused, after["refused"].(string))
	}
	assert.Equal(t, []string{"user_name", "email", "email", "reinstate"}, refused)
	var events []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Where("action = ?", ActionUserReject).Find(&events))
	for _, e := range events {
		assert.NotContains(t, e.Metadata, "-new")
		assert.NotContains(t, e.Metadata, "X12 New")
	}
}

// TestGenerateTokenActor (X17f 4.2): a doer who may not act any more after the wait for the administrator lock gets no
// token account, flag or token, and the token in use stays.
func TestGenerateTokenActor(t *testing.T) {
	ctx := t.Context()
	// made is everything that a generation writes
	made := func(t *testing.T) []any {
		t.Helper()
		var (
			bots     []*user_model.User
			tokens   []*auth_model.AccessToken
			records  []*slithub_credential_model.TokenRecord
			mappings []*slithub_scim_model.Mapping
			events   []*audit_model.Event
		)
		require.NoError(t, db.GetEngine(ctx).Where("type = ?", user_model.UserTypeBot).Asc("id").Find(&bots))
		require.NoError(t, db.GetEngine(ctx).Asc("id").Find(&tokens))
		require.NoError(t, db.GetEngine(ctx).Asc("token_id").Find(&records))
		require.NoError(t, db.GetEngine(ctx).Asc("id").Find(&mappings))
		require.NoError(t, db.GetEngine(ctx).NotIn("action", "user_demote", "user:status:admin", "user_prohibit_login_set").Asc("id").Find(&events))
		return []any{bots, tokens, records, mappings, events}
	}

	for name, end := range map[string]func(ctx context.Context, doer *user_model.User) error{
		"demoted": adminflagtest.Demote,
		"blocked": func(ctx context.Context, doer *user_model.User) error {
			return user_service.UpdateAuth(ctx, doer, &user_service.UpdateAuthOptions{ProhibitLogin: optional.Some(true)})
		},
		"made inactive": func(ctx context.Context, doer *user_model.User) error { // without its event, which made would count
			doer.IsActive = false
			return user_model.UpdateUserCols(ctx, doer, "is_active")
		},
	} {
		for _, again := range []bool{false, true} {
			what := "the first generation"
			if again {
				what = "a regeneration"
			}
			t.Run(what+", the doer is "+name, func(t *testing.T) {
				adminflagtest.Reset(t)
				doer, other := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "other", true)
				if again {
					_, err := GenerateToken(ctx, other)
					require.NoError(t, err)
				}
				before, committed := made(t), adminflagtest.Copy(doer)
				var value string
				err := adminflagtest.Behind(t, func(ctx context.Context) error { return end(ctx, committed) },
					func() (err error) { value, err = GenerateToken(ctx, doer); return err })
				require.ErrorIs(t, err, adminflag.ErrActor)
				if value != "" {
					t.Error("a refused generation returned a token value")
				}
				for i, now := range made(t) { // by number only, so no token hash reaches the output
					assert.True(t, reflect.DeepEqual(before[i], now), "a refused generation changed part %d", i)
				}
				if again {
					row, err := slithub_scim_model.TokenRow(ctx)
					require.NoError(t, err)
					rec, err := slithub_credential_model.GetTokenRecord(ctx, row.TokenID)
					require.NoError(t, err)
					assert.Zero(t, rec.RevokedUnix)
				}
			})
		}
	}
}

// TestDeprovisionAudit (X17f 4.6): a deprovision shows the sign-in block it wrote and the value it stored, and it
// changes nothing when one of its events cannot be written.
func TestDeprovisionAudit(t *testing.T) {
	ctx := t.Context()
	start := func(t *testing.T) (doer, u *user_model.User) {
		t.Helper()
		adminflagtest.Reset(t)
		doer = adminflagtest.Account(t, "doer", true)
		_, _, err := CreateUser(ctx, doer, scimUser("leaver", "leaver@example.org"))
		require.NoError(t, err)
		return doer, unittest.AssertExistsAndLoadBean(t, &user_model.User{LowerName: "leaver"})
	}

	for _, c := range []struct {
		name           string
		block          func(t *testing.T, doer, u *user_model.User)
		blocked, prior bool
	}{
		{"an open account", func(*testing.T, *user_model.User, *user_model.User) {}, false, false},
		{"blocked by a held request", func(t *testing.T, doer, u *user_model.User) {
			_, err := slithub_erasure.Submit(ctx, doer, slithub_erasure.SubmitOptions{Kind: slithub_erasure_model.KindDelete, UserID: u.ID})
			require.NoError(t, err)
		}, true, false},
		{"blocked by an administrator", func(t *testing.T, _, u *user_model.User) {
			require.NoError(t, user_service.UpdateAuth(ctx, u, &user_service.UpdateAuthOptions{ProhibitLogin: optional.Some(true)}))
		}, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			doer, u := start(t)
			c.block(t, doer, u)
			require.NoError(t, Deprovision(ctx, doer, u.ID))
			list := adminflagtest.EventsOf(t, ActionUserDeprovision)
			require.Len(t, list, 1)
			assert.Equal(t, doer.ID, list[0].ActorID)
			shown := audit_model.DecodeMetadata(list[0].Metadata)
			before, after := shown["before"].(map[string]any), shown["after"].(map[string]any)
			assert.Equal(t, c.blocked, before["prohibit_login"])
			assert.Equal(t, true, after["prohibit_login"])
			assert.Equal(t, c.prior, after["scim_prior_prohibit_login"])
			m, err := slithub_scim_model.Get(ctx, slithub_scim_model.KindUser, u.ID)
			require.NoError(t, err)
			assert.Equal(t, c.prior, m.PriorProhibitLogin)
		})
	}

	// stored is what Deprovision writes beside the rows of adminflagtest.Read
	stored := func(t *testing.T, id int64) []any {
		t.Helper()
		var (
			collaborations []*repo_model.Collaboration
			events         []*audit_model.Event
		)
		require.NoError(t, db.GetEngine(ctx).Where("user_id = ?", id).Asc("id").Find(&collaborations))
		require.NoError(t, db.GetEngine(ctx).Asc("id").Find(&events))
		m, err := slithub_scim_model.Get(ctx, slithub_scim_model.KindUser, id)
		require.NoError(t, err)
		return []any{collaborations, events, m}
	}
	for _, c := range []struct {
		name string
		join func(t *testing.T, doer, u *user_model.User)
	}{
		{"no membership", func(*testing.T, *user_model.User, *user_model.User) {}},
		{"a member of an organisation", func(t *testing.T, doer, u *user_model.User) {
			_, org := adminflagtest.Own(t, doer)
			require.NoError(t, organization.AddOrgUser(ctx, org.ID, u.ID))
		}},
		{"a collaborator of a repository", func(t *testing.T, doer, u *user_model.User) {
			repo, _ := adminflagtest.Own(t, doer)
			require.NoError(t, repo_service.AddOrUpdateCollaborator(ctx, repo, u, perm.AccessModeWrite))
		}},
	} {
		t.Run(c.name+", without the event", func(t *testing.T) {
			doer, u := start(t)
			c.join(t, doer, u)
			before, rows := adminflagtest.Read(t, u.ID), stored(t, u.ID)
			repair := adminflagtest.BreakAudit(t)
			err := Deprovision(ctx, doer, u.ID)
			repair()
			require.Error(t, err)
			adminflagtest.Unchanged(t, u.ID, before, "a deprovision without its event")
			assert.Equal(t, rows, stored(t, u.ID))

			for range 2 { // the second call finds nothing to do
				require.NoError(t, Deprovision(ctx, doer, u.ID))
				assert.Len(t, adminflagtest.EventsOf(t, ActionUserDeprovision), 1)
			}
			got := adminflagtest.Reload(t, u.ID)
			assert.True(t, got.ProhibitLogin)
			assert.False(t, got.IsActive)
			assert.Equal(t, 0, unittest.GetCount(t, &organization.OrgUser{UID: u.ID}))
			assert.Equal(t, 0, unittest.GetCount(t, &repo_model.Collaboration{UserID: u.ID}))
		})
	}
}

// storedFile is one entry below the repository root.
type storedFile struct {
	info os.FileInfo
	data string
}

// storedFiles reads every entry below the repository root of the test, by its path there. It follows no link.
func storedFiles(t *testing.T) map[string]storedFile {
	t.Helper()
	files := map[string]storedFile{}
	require.NoError(t, filepath.WalkDir(setting.RepoRootPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == setting.RepoRootPath {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		f := storedFile{info: info}
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			f.data = string(data)
		}
		rel, err := filepath.Rel(setting.RepoRootPath, path)
		files[filepath.ToSlash(rel)] = f
		return err
	}))
	return files
}

// sameFiles checks that the repository root holds exactly the entries of before, each with its identity, mode and
// content, and that only the directory from now has the name to.
func sameFiles(t *testing.T, before map[string]storedFile, from, to, what string) {
	t.Helper()
	now, want := storedFiles(t), map[string]storedFile{}
	for path, f := range before {
		if rest, ok := strings.CutPrefix(path+"/", from+"/"); ok {
			path = strings.TrimSuffix(to+"/"+rest, "/")
		}
		want[path] = f
	}
	var differ []string
	for path, f := range want {
		if n, ok := now[path]; !ok || !os.SameFile(f.info, n.info) || f.info.Mode() != n.info.Mode() || f.data != n.data {
			differ = append(differ, path)
		}
	}
	for path := range now {
		if _, ok := want[path]; !ok {
			differ = append(differ, path)
		}
	}
	if len(differ) > 0 {
		slices.Sort(differ)
		assert.Fail(t, what+": the directories are wrong", "%d paths differ, the first is %s", len(differ), differ[0])
	}
}

// TestSCIMRenameFailureRestoresAll (contract X17g 6 b, SEC-X17g, BR-IAM-03-015): a SCIM change that fails after its
// rename leaves the account, its addresses, redirects, mapping, events and repository directory as they were, and the
// repeat of the call does the whole change.
func TestSCIMRenameFailureRestoresAll(t *testing.T) {
	const (
		oldName, oldDir, oldEmail, oldExternal = "Red-Old", "red-old", "red.old@example.org", "x17g-old"
		newUserName, newName, newDir           = "Red.New", "Red-New", "red-new"
		newEmail, newExternal                  = "red.new@example.org", "x17g-new"
		otherEmail, otherExternal              = "red.other@example.org", "x17g-other"
	)
	ctx := t.Context()

	// create makes a SCIM account with a real repository and a marker file in it
	create := func(t *testing.T, doer *user_model.User, userName, email, external string) (*user_model.User, *repo_model.Repository) {
		t.Helper()
		in := scimUser(userName, email)
		in.ExternalID = external
		out, _, err := CreateUser(ctx, doer, in)
		require.NoError(t, err)
		id, err := strconv.ParseInt(out.ID, 10, 64)
		require.NoError(t, err)
		u := adminflagtest.Reload(t, id)
		repo, err := repo_service.CreateRepositoryDirectly(ctx, u, u, repo_service.CreateRepoOptions{Name: "kept"}, true)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(gitrepo.RepoLocalPath(repo), "x17g-marker"), []byte(userName), 0o600))
		return adminflagtest.Reload(t, id), repo
	}
	// rows is what the database holds beside the rows of adminflagtest.Read
	rows := func(t *testing.T) map[string]any {
		t.Helper()
		var (
			redirects []*user_model.Redirect
			mappings  []*slithub_scim_model.Mapping
		)
		require.NoError(t, db.GetEngine(ctx).Asc("id").Find(&redirects))
		require.NoError(t, db.GetEngine(ctx).Asc("id").Find(&mappings))
		return map[string]any{"redirects": redirects, "mappings": mappings, "events": adminflagtest.AllEvents(t)}
	}
	// call submits the new userName with an address and an externalId; "" is not submitted
	call := func(doer *user_model.User, id int64, email, external string) (*structs.SlithubSCIMUser, error) {
		ops := []structs.SlithubSCIMPatchOp{}
		for _, v := range [][2]string{{"userName", newUserName}, {"emails", email}, {"externalId", external}} {
			if v[1] != "" {
				ops = append(ops, structs.SlithubSCIMPatchOp{Op: "replace", Path: v[0], Value: json.RawMessage(strconv.Quote(v[1]))})
			}
		}
		return UpdateUser(ctx, doer, id, ops)
	}

	for _, c := range []struct {
		name                          string
		refuse                        audit_model.Action // the only event that the database refuses
		lost                          int                // best-effort events that the refused call loses
		conflict                      string             // the start of the 409 detail, "" for another error
		email, external               string             // of the refused call
		repeatEmail, repeatExternalID string
	}{
		{"rename_event", audit_model.UserName, 1, "", newEmail, newExternal, newEmail, newExternal},
		{"address_event", audit_model.UserEmailPrimaryChange, 1, "", newEmail, newExternal, newEmail, newExternal},
		{"final_event", ActionUserUpdate, 0, "", newEmail, newExternal, newEmail, newExternal},
		{"address_taken", "", 0, "emails: rule unique", otherEmail, "", newEmail, ""},
		{"external_id_taken", "", 0, "externalId: rule unique", "", otherExternal, "", newExternal},
	} {
		t.Run(c.name, func(t *testing.T) {
			adminflagtest.Reset(t)
			require.Empty(t, storedFiles(t), "the repository root is the empty one of this test")
			doer := adminflagtest.Account(t, "doer", true)
			u, repo := create(t, doer, "Red.Old", oldEmail, oldExternal)
			other, _ := create(t, doer, "Red.Other", otherEmail, otherExternal)
			require.Equal(t, oldName, u.Name)

			files := storedFiles(t)
			require.Equal(t, "Red.Old", files[oldDir+"/kept.git/x17g-marker"].data)
			require.Equal(t, "Red.Other", files["red-other/kept.git/x17g-marker"].data)
			require.Nil(t, files[newDir].info, "nothing stands under the new name")
			before, beforeOther, beforeRows := adminflagtest.Read(t, u.ID), adminflagtest.Read(t, other.ID), rows(t)

			allow := func() {}
			if c.refuse != "" {
				allow = adminflagtest.RefuseEvent(t, c.refuse, "")
			}
			lost := testutil.ToFloat64(slithub_audit_model.WriteFailures)
			out, err := call(doer, u.ID, c.email, c.external)
			assert.Equal(t, c.lost, int(testutil.ToFloat64(slithub_audit_model.WriteFailures)-lost), "lost events")
			allow()

			const failed = "a change that failed"
			require.Error(t, err)
			assert.Nil(t, out)
			if c.conflict != "" {
				var e *Error
				require.ErrorAs(t, err, &e)
				assert.Equal(t, http.StatusConflict, e.Status)
				assert.Equal(t, scimTypeUnique, e.Type)
				assert.Contains(t, e.Detail, c.conflict)
			}
			sameFiles(t, files, oldDir, oldDir, failed)
			adminflagtest.Unchanged(t, u.ID, before, failed)
			adminflagtest.Unchanged(t, other.ID, beforeOther, failed+", the other account")
			for name, now := range rows(t) {
				assert.True(t, reflect.DeepEqual(beforeRows[name], now), "%s changed: %s", failed, name)
			}

			wantEmail, wantExternal, addressEvents := oldEmail, oldExternal, 0
			if c.repeatEmail != "" {
				wantEmail, addressEvents = c.repeatEmail, 1
			}
			if c.repeatExternalID != "" {
				wantExternal = c.repeatExternalID
			}
			out, err = call(doer, u.ID, c.repeatEmail, c.repeatExternalID)
			require.NoError(t, err, "the repeat")
			assert.Equal(t, newUserName, out.UserName)
			assert.Equal(t, wantExternal, out.ExternalID)
			got := adminflagtest.Reload(t, u.ID)
			assert.Equal(t, []string{newName, newDir, wantEmail}, []string{got.Name, got.LowerName, got.Email}, "the account after the repeat")
			addresses, err := user_model.GetEmailAddresses(ctx, u.ID)
			require.NoError(t, err)
			require.Len(t, addresses, 1)
			assert.Equal(t, wantEmail, addresses[0].Email)
			assert.True(t, addresses[0].IsPrimary)
			redirect, _ := user_model.LookupUserRedirect(ctx, oldName)
			assert.Equal(t, u.ID, redirect, "the redirect of the old name")
			assert.Equal(t, newName, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repo.ID}).OwnerName)
			m, err := slithub_scim_model.Get(ctx, slithub_scim_model.KindUser, u.ID)
			require.NoError(t, err)
			assert.Equal(t, []string{newUserName, wantExternal}, []string{m.UserName, m.ExternalID}, "the mapping after the repeat")
			assert.Len(t, adminflagtest.EventsOf(t, audit_model.UserName), 1)
			assert.Len(t, adminflagtest.EventsOf(t, audit_model.UserEmailPrimaryChange), addressEvents)
			assert.Len(t, adminflagtest.EventsOf(t, ActionUserUpdate), 1)
			sameFiles(t, files, oldDir, newDir, "the repeat")
			adminflagtest.Unchanged(t, other.ID, beforeOther, "the repeat, the other account")
		})
	}
}
