// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package invite

import (
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_role_model "gitea.dev/models/slithub/role"
	slithub_share "gitea.dev/models/slithub/share"
	slithub_team_model "gitea.dev/models/slithub/team"
	slithub_userclass "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/services/mailer"
	sender_service "gitea.dev/services/mailer/sender"
	slithub_role "gitea.dev/services/slithub/role"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/builder"
)

// fixtures: user 2 owns organisation 3 (team 2 "team1" write), repository 3 is private in organisation 3, user 8 has
// no path to it.
func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
}

func usr(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func teamTarget(t *testing.T) Target {
	return Target{
		Org:  unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3}),
		Team: unittest.AssertExistsAndLoadBean(t, &organization.Team{ID: 2}),
	}
}

func events(t *testing.T, action string) int64 {
	n, err := db.GetEngine(t.Context()).Where("action = ?", action).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

func status(err error) int {
	if e, ok := AsError(err); ok {
		return e.Status
	}
	return 0
}

func TestInviteRefusesAuditor(t *testing.T) {
	prepare(t)
	require.NoError(t, slithub_userclass.SetAuditorRow(t.Context(), 2, true))
	_, err := Invite(t.Context(), usr(t, 2), teamTarget(t), "user8", "", time.Time{})
	assert.Equal(t, http.StatusForbidden, status(err))
	assert.Contains(t, err.Error(), "rule auditor")
}

func TestInviteTeamByUsernameKeepsRoleAndExpiry(t *testing.T) {
	prepare(t)
	exp := time.Now().UTC().AddDate(0, 0, 30)
	exp = time.Date(exp.Year(), exp.Month(), exp.Day(), 0, 0, 0, 0, time.UTC)
	tt := teamTarget(t)
	res, err := Invite(t.Context(), usr(t, 2), tt, "user8", "", exp)
	require.NoError(t, err)
	assert.Equal(t, "user8", res.Username)
	assert.True(t, tt.Team.IsMember(t.Context(), 8))
	es, err := slithub_share.ListExpiries(t.Context(), slithub_share.KindTeam, 2)
	require.NoError(t, err)
	require.Len(t, es, 1)
	assert.Equal(t, exp.Unix(), es[0].ExpiresUnix)
	assert.EqualValues(t, 1, events(t, "invitation_create"))

	_, err = Invite(t.Context(), usr(t, 2), tt, "user8", "", time.Time{})
	assert.Equal(t, http.StatusConflict, status(err), "a member is not invited again")
	_, err = Invite(t.Context(), usr(t, 2), tt, "user8", "developer", time.Time{})
	assert.Equal(t, http.StatusUnprocessableEntity, status(err), "a team invitation carries no role")
}

func TestInviteRefusesNonOwner(t *testing.T) {
	prepare(t)
	_, err := Invite(t.Context(), usr(t, 8), teamTarget(t), "user10", "", time.Time{})
	assert.Equal(t, http.StatusForbidden, status(err))
}

func TestInviteRepoByUsernameKeepsRoleAndExpiry(t *testing.T) {
	prepare(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	exp := time.Now().UTC().AddDate(0, 0, 10)
	res, err := Invite(t.Context(), usr(t, 2), Target{Repo: repo}, "user8", "triage", exp)
	require.NoError(t, err)
	assert.Equal(t, "triage", res.Role)
	p, err := access_model.GetIndividualUserRepoPermission(t.Context(), repo, usr(t, 8))
	require.NoError(t, err)
	assert.True(t, p.CanRead(unit.TypeCode))
	assert.False(t, p.CanWrite(unit.TypeCode))
	es, err := slithub_share.ListExpiries(t.Context(), slithub_share.KindRepo, repo.ID)
	require.NoError(t, err)
	assert.Len(t, es, 1)

	_, err = Invite(t.Context(), usr(t, 2), Target{Repo: repo}, "user10", "no_such_role", time.Time{})
	assert.Equal(t, http.StatusUnprocessableEntity, status(err))
}

func TestAcceptTeamKeepsRoleAndExpiry(t *testing.T) {
	prepare(t)
	tt := teamTarget(t)
	exp := time.Now().UTC().AddDate(0, 0, 20)
	ti, err := organization.CreateTeamInvite(t.Context(), usr(t, 2), tt.Team, "user8@example.com")
	require.NoError(t, err)
	require.NoError(t, db.Insert(t.Context(), &slithub_share.Invitation{Kind: slithub_share.KindTeam, TeamInviteID: ti.ID, TeamID: 2, OrgID: 3, Email: ti.Email, AccessExpiresUnix: exp.Unix(), InviterID: 2, CreatedUnix: time.Now().Unix()}))
	require.NoError(t, AcceptTeam(t.Context(), usr(t, 8), ti, tt.Team))
	assert.True(t, tt.Team.IsMember(t.Context(), 8))
	es, err := slithub_share.ListExpiries(t.Context(), slithub_share.KindTeam, 2)
	require.NoError(t, err)
	require.Len(t, es, 1)
	assert.Equal(t, exp.Unix(), es[0].ExpiresUnix)
	n, err := slithub_share.CountInvitations(t.Context(), builder.Eq{"team_invite_id": ti.ID})
	require.NoError(t, err)
	assert.Zero(t, n)
	unittest.AssertNotExistsBean(t, &organization.TeamInvite{ID: ti.ID})
}

func TestAcceptRepoKeepsRoleAndExpiry(t *testing.T) {
	prepare(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	token := "test-token-of-forty-three-characters-xxxxx"
	h := slithub_share.HashToken(token)
	exp := time.Now().UTC().AddDate(0, 0, 20)
	require.NoError(t, db.Insert(t.Context(), &slithub_share.Invitation{Kind: slithub_share.KindRepo, RepoID: 3, OrgID: 3, Email: "x@example.com", Role: "triage", TokenHash: &h, AccessExpiresUnix: exp.Unix(), InviterID: 2, CreatedUnix: time.Now().Unix()}))
	_, err := AcceptRepo(t.Context(), usr(t, 8), token)
	require.NoError(t, err)
	p, err := access_model.GetIndividualUserRepoPermission(t.Context(), repo, usr(t, 8))
	require.NoError(t, err)
	assert.True(t, p.CanRead(unit.TypeCode))
	assert.False(t, p.CanWrite(unit.TypeCode))
	_, err = AcceptRepo(t.Context(), usr(t, 8), token)
	assert.Equal(t, http.StatusNotFound, status(err), "the token works once")
}

func TestRunDueOneReminderPerThreshold(t *testing.T) {
	prepare(t)
	day := int64(24 * 3600)
	inv := &slithub_share.Invitation{Kind: slithub_share.KindRepo, RepoID: 3, OrgID: 3, Email: "nobody-registered@example.com", Role: "guest", InviterID: 2, CreatedUnix: time.Now().Unix() - 10*day - 60}
	require.NoError(t, db.Insert(t.Context(), inv))
	require.NoError(t, RunDue(t.Context(), usr(t, 1)))
	got, err := slithub_share.GetInvitationByID(t.Context(), inv.ID)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, 3, got.RemindersSent, "ageing straight to day 10 counts all three thresholds at once")
	require.NoError(t, RunDue(t.Context(), usr(t, 1)))
	got, err = slithub_share.GetInvitationByID(t.Context(), inv.ID)
	require.NoError(t, err)
	assert.Equal(t, 3, got.RemindersSent)
}

func TestRunDueDeletesAtDay90(t *testing.T) {
	prepare(t)
	day := int64(24 * 3600)
	old := &slithub_share.Invitation{Kind: slithub_share.KindRepo, RepoID: 3, OrgID: 3, Email: "old@example.com", Role: "guest", InviterID: 2, CreatedUnix: time.Now().Unix() - 90*day - 60}
	young := &slithub_share.Invitation{Kind: slithub_share.KindRepo, RepoID: 3, OrgID: 3, Email: "young@example.com", Role: "guest", InviterID: 2, CreatedUnix: time.Now().Unix()}
	require.NoError(t, db.Insert(t.Context(), old))
	require.NoError(t, db.Insert(t.Context(), young))
	require.NoError(t, RunDue(t.Context(), usr(t, 1)))
	got, err := slithub_share.GetInvitationByID(t.Context(), old.ID)
	require.NoError(t, err)
	assert.Nil(t, got)
	got, err = slithub_share.GetInvitationByID(t.Context(), young.ID)
	require.NoError(t, err)
	assert.NotNil(t, got)
	assert.EqualValues(t, 1, events(t, "invitation_delete"))
}

func TestRunDueRemovesExpiredAccess(t *testing.T) {
	prepare(t)
	tt := teamTarget(t)
	_, err := Invite(t.Context(), usr(t, 2), tt, "user8", "", time.Time{})
	require.NoError(t, err)
	require.NoError(t, slithub_share.SetExpiry(t.Context(), slithub_share.KindTeam, 2, 8, time.Now().Unix()-1, 2))
	require.NoError(t, RunDue(t.Context(), usr(t, 1)))
	assert.False(t, tt.Team.IsMember(t.Context(), 8))
	assert.EqualValues(t, 1, events(t, "access_expire"))
}

func TestRunDueSweepsOrphans(t *testing.T) {
	prepare(t)
	require.NoError(t, db.Insert(t.Context(), &slithub_share.Share{Kind: slithub_share.KindRepo, TargetID: 999999, GroupID: 3, MaxRole: "guest"}))
	require.NoError(t, db.Insert(t.Context(), &slithub_share.Share{Kind: slithub_share.KindRepo, TargetID: 3, GroupID: 3, MaxRole: "guest"}))
	require.NoError(t, db.Insert(t.Context(), &slithub_share.SharePolicy{OrgID: 999998, PreventSharing: true}))
	require.NoError(t, RunDue(t.Context(), usr(t, 1)))
	rows, err := slithub_share.ListShares(t.Context(), slithub_share.KindRepo, 999999)
	require.NoError(t, err)
	assert.Empty(t, rows)
	rows, err = slithub_share.ListShares(t.Context(), slithub_share.KindRepo, 3)
	require.NoError(t, err)
	assert.Len(t, rows, 1)
	n, err := db.GetEngine(t.Context()).Where("org_id = ?", 999998).Count(new(slithub_share.SharePolicy))
	require.NoError(t, err)
	assert.Zero(t, n)
}

// mailOn gives the instance a mailer for e-mail invitations; nothing leaves (the test has no mail queue).
func mailOn(t *testing.T) {
	t.Cleanup(test.MockVariableValue(&setting.MailService, &setting.Mailer{}))
	t.Cleanup(test.MockVariableValue(&mailer.SendAsync, func(...*sender_service.Message) {}))
}

func maxPending(t *testing.T, n int64) {
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyInviteMaxPending, Value: n}})
	t.Cleanup(func() { registry.Replace(nil) })
}

func countRows(t *testing.T, bean any) int64 {
	n, err := db.GetEngine(t.Context()).Count(bean)
	require.NoError(t, err)
	return n
}

// subgroup17 makes organisation 17 a child of organisation 3 for the test.
func subgroup17(t *testing.T) {
	grouptree.Replace([]grouptree.Node{{OrgID: 17, ParentID: 3, Segment: "c", Depth: 2}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
}

// S31 :66, :78: pending e-mail invitations of a scope are capped by invite.max_pending.
func TestInviteMaxPending(t *testing.T) {
	prepare(t)
	mailOn(t)
	maxPending(t, 2)
	tt := teamTarget(t)
	for _, e := range []string{"mp1@example.com", "mp2@example.com"} {
		_, err := Invite(t.Context(), usr(t, 2), tt, e, "", time.Time{})
		require.NoError(t, err)
	}
	invs, tis := countRows(t, new(slithub_share.Invitation)), countRows(t, new(organization.TeamInvite))
	_, err := Invite(t.Context(), usr(t, 2), tt, "mp3@example.com", "", time.Time{})
	require.Error(t, err)
	assert.Equal(t, http.StatusTooManyRequests, status(err))
	assert.Contains(t, err.Error(), "email: rule invite.max_pending: at most 2 pending invitations")
	assert.Equal(t, invs, countRows(t, new(slithub_share.Invitation)))
	assert.Equal(t, tis, countRows(t, new(organization.TeamInvite)))
	_, err = Invite(t.Context(), usr(t, 2), tt, "user8", "", time.Time{})
	require.NoError(t, err, "a username invitation is not counted")
}

// X12-39: parallel invitations of one organisation never pass invite.max_pending (PostgreSQL only).
func TestInviteMaxPendingParallel(t *testing.T) {
	if setting.Database.Type.IsSQLite3() {
		t.Skip("SQLite has one writer per database; the row lock runs on PostgreSQL (A-57)")
	}
	prepare(t)
	mailOn(t)
	maxPending(t, 3)
	tt := teamTarget(t)
	doer := usr(t, 2)
	errs := make([]error, 5)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = Invite(t.Context(), doer, tt, fmt.Sprintf("par%d@example.com", i), "", time.Time{})
		}(i)
	}
	wg.Wait()
	ok, refused := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case status(err) == http.StatusTooManyRequests:
			refused++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	assert.Equal(t, 3, ok)
	assert.Equal(t, 2, refused)
	n, err := slithub_share.CountInvitations(t.Context(), builder.Eq{"org_id": 3})
	require.NoError(t, err)
	assert.EqualValues(t, 3, n)
}

func customRole(t *testing.T, orgID int64) *slithub_role_model.Role {
	r, err := slithub_role.CreateRole(t.Context(), usr(t, 1), slithub_role.OrgScope(orgID), slithub_role.CreateOptions{Name: "deployer",
		BaseRole: slithub_role_model.KeyDeveloper, Permissions: []string{slithub_role_model.PermManageDeployTokens}})
	require.NoError(t, err)
	return r
}

// inviteRepoEmail invites inv@example.com to repository 3 with role and returns the row with a known token.
func inviteRepoEmail(t *testing.T, role string) (*slithub_share.Invitation, string) {
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	res, err := Invite(t.Context(), usr(t, 2), Target{Repo: repo}, "inv@example.com", role, time.Time{})
	require.NoError(t, err)
	inv, err := slithub_share.GetInvitationByID(t.Context(), res.ID)
	require.NoError(t, err)
	require.NotNil(t, inv)
	token := "x12b-test-token-of-forty-three-characters-x"
	h := slithub_share.HashToken(token)
	_, err = db.GetEngine(t.Context()).ID(inv.ID).Cols("token_hash").Update(&slithub_share.Invitation{TokenHash: &h})
	require.NoError(t, err)
	return inv, token
}

// S31 :23, :78: a repository invitation carries an organisation custom role.
func TestInviteRepoCustomRole(t *testing.T) {
	prepare(t)
	mailOn(t)
	r := customRole(t, 3)
	inv, token := inviteRepoEmail(t, strconv.FormatInt(r.ID, 10))
	assert.Empty(t, inv.Role)
	assert.Equal(t, r.ID, inv.RoleID)
	_, err := AcceptRepo(t.Context(), usr(t, 8), token)
	require.NoError(t, err)
	a, err := slithub_role_model.GetAssignment(t.Context(), slithub_role_model.ScopeRepo, 3, slithub_role_model.PrincipalUser, 8)
	require.NoError(t, err)
	require.NotNil(t, a)
	assert.Equal(t, r.ID, a.RoleID)
	row, err := slithub_role_model.RowOf(t.Context(), a.RoleKey, a.RoleID)
	require.NoError(t, err)
	dev, _ := slithub_role_model.Predefined(slithub_role_model.KeyDeveloper)
	assert.Equal(t, dev.Rank, row.Rank)
	assert.Contains(t, row.Perms, slithub_role_model.PermManageDeployTokens)

	other := customRole(t, 17)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	_, err = Invite(t.Context(), usr(t, 2), Target{Repo: repo}, "other@example.com", strconv.FormatInt(other.ID, 10), time.Time{})
	require.Error(t, err)
	assert.Equal(t, http.StatusUnprocessableEntity, status(err))
	assert.Contains(t, err.Error(), "role: rule role: unknown role")
}

// S31 :32, :82: a custom role deleted before acceptance refuses the acceptance and writes nothing.
func TestAcceptRepoRefusesDeletedCustomRole(t *testing.T) {
	prepare(t)
	mailOn(t)
	r := customRole(t, 3)
	inv, token := inviteRepoEmail(t, strconv.FormatInt(r.ID, 10))
	require.NoError(t, slithub_role.DeleteRole(t.Context(), usr(t, 1), slithub_role.OrgScope(3), r.ID))
	_, err := AcceptRepo(t.Context(), usr(t, 8), token)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, status(err))
	assert.Contains(t, err.Error(), "role: rule role_deleted")
	unittest.AssertNotExistsBean(t, &repo_model.Collaboration{RepoID: 3, UserID: 8})
	a, err := slithub_role_model.GetAssignment(t.Context(), slithub_role_model.ScopeRepo, 3, slithub_role_model.PrincipalUser, 8)
	require.NoError(t, err)
	assert.Nil(t, a)
	es, err := slithub_share.ListExpiries(t.Context(), slithub_share.KindRepo, 3)
	require.NoError(t, err)
	assert.Empty(t, es)
	assert.Zero(t, events(t, "invitation_accept"))
	got, err := slithub_share.GetInvitationByID(t.Context(), inv.ID)
	require.NoError(t, err)
	assert.NotNil(t, got, "the invitation row stays")
}

// S31 :23: accepting a team invitation gives the team's custom role.
func TestAcceptTeamGivesTeamCustomRole(t *testing.T) {
	prepare(t)
	r := customRole(t, 3)
	require.NoError(t, slithub_role.Assign(t.Context(), usr(t, 2), slithub_role.OrgScope(3),
		slithub_role.Principal{Type: slithub_role_model.PrincipalTeam, TeamID: 2}, slithub_role.RoleRef{ID: r.ID}))
	tt := teamTarget(t)
	ti, err := organization.CreateTeamInvite(t.Context(), usr(t, 2), tt.Team, "user8@example.com")
	require.NoError(t, err)
	require.NoError(t, db.Insert(t.Context(), &slithub_share.Invitation{Kind: slithub_share.KindTeam, TeamInviteID: ti.ID, TeamID: 2, OrgID: 3, Email: ti.Email, InviterID: 2, CreatedUnix: time.Now().Unix()}))
	require.NoError(t, AcceptTeam(t.Context(), usr(t, 8), ti, tt.Team))
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	g, err := slithub_role_model.ResolveRepoRole(t.Context(), repo, usr(t, 8))
	require.NoError(t, err)
	assert.True(t, g.Has(slithub_role_model.PermManageDeployTokens))
	dev, _ := slithub_role_model.Predefined(slithub_role_model.KeyDeveloper)
	assert.Equal(t, dev.Rank, g.Rank)
}

// S31 :25, :126: a subgroup team is invited by user name (member at once) and by e-mail (pending, org_id of the subgroup).
func TestInviteSubgroupTeamByUsernameAndEmail(t *testing.T) {
	prepare(t)
	mailOn(t)
	subgroup17(t)
	tm := &organization.Team{OrgID: 17, LowerName: "writers", Name: "writers", AccessMode: perm.AccessModeWrite}
	require.NoError(t, db.Insert(t.Context(), tm))
	tgt := Target{Org: unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 17}), Team: tm}
	exp := time.Now().UTC().AddDate(0, 0, 30)
	_, err := Invite(t.Context(), usr(t, 1), tgt, "user8", "", exp)
	require.NoError(t, err)
	assert.True(t, tm.IsMember(t.Context(), 8))
	es, err := slithub_share.ListExpiries(t.Context(), slithub_share.KindTeam, tm.ID)
	require.NoError(t, err)
	assert.Len(t, es, 1)
	var evs []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", "invitation_create").Find(&evs))
	require.Len(t, evs, 1)
	assert.Contains(t, evs[0].Metadata, "username")

	_, err = Invite(t.Context(), usr(t, 1), tgt, "inv-sg@example.com", "", exp)
	require.NoError(t, err)
	n, err := db.GetEngine(t.Context()).Where("team_id = ? AND email = ?", tm.ID, "inv-sg@example.com").Count(new(organization.TeamInvite))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	var side []*slithub_share.Invitation
	require.NoError(t, db.GetEngine(t.Context()).Where("team_id = ?", tm.ID).Find(&side))
	require.Len(t, side, 1)
	assert.EqualValues(t, 17, side[0].OrgID)
	assert.Equal(t, unixOf(exp), side[0].AccessExpiresUnix)
}

// X12-38: the organisation DELETE of a repository invitation answers 404.
func TestDeleteOrgInvitationOfRepoKind404(t *testing.T) {
	prepare(t)
	inv := &slithub_share.Invitation{Kind: slithub_share.KindRepo, RepoID: 3, OrgID: 3, Email: "del@example.com", Role: "guest", InviterID: 2, CreatedUnix: time.Now().Unix()}
	require.NoError(t, db.Insert(t.Context(), inv))
	org3 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	err := DeleteInvitation(t.Context(), usr(t, 2), Target{Org: org3}, inv.ID)
	assert.Equal(t, http.StatusNotFound, status(err))
	got, err := slithub_share.GetInvitationByID(t.Context(), inv.ID)
	require.NoError(t, err)
	assert.NotNil(t, got, "the row stays")
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	require.NoError(t, DeleteInvitation(t.Context(), usr(t, 2), Target{Repo: repo}, inv.ID))
	got, err = slithub_share.GetInvitationByID(t.Context(), inv.ID)
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.EqualValues(t, 1, events(t, "invitation_delete"))
}

// X12a 4.4 (D-94): the scheduled run clears an expired role-row grant with the cron doer as the audit actor.
func TestRunDueExpiresRoleRowWithCronDoer(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	cron := &user_model.User{ID: -1, Name: "(Cron)", LowerName: "(cron)"}
	grant := func(uid int64) {
		require.NoError(t, db.Insert(ctx, &repo_model.Collaboration{RepoID: 3, UserID: uid, Mode: perm.AccessModeRead}))
		_, err := slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeRepo, TargetID: 3, PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: uid, RoleKey: "triage", CreatedBy: 2})
		require.NoError(t, err)
	}
	grant(4)
	require.NoError(t, slithub_share.SetExpiry(ctx, slithub_share.KindRepo, 3, 4, time.Now().Unix()-60, 2))
	require.NoError(t, RunDue(ctx, cron))
	a, err := slithub_role_model.GetAssignment(ctx, slithub_role_model.ScopeRepo, 3, slithub_role_model.PrincipalUser, 4)
	require.NoError(t, err)
	assert.Nil(t, a)
	unittest.AssertNotExistsBean(t, &repo_model.Collaboration{RepoID: 3, UserID: 4})
	unittest.AssertNotExistsBean(t, &slithub_share.AccessExpiry{Kind: slithub_share.KindRepo, TargetID: 3, UserID: 4})
	for _, action := range []string{"role_unassign", "access_expire"} {
		n, err := db.GetEngine(ctx).Where("action = ? AND actor_id = ?", action, -1).Count(new(audit_model.Event))
		require.NoError(t, err)
		assert.EqualValues(t, 1, n, action)
	}

	// control: the user-driven path keeps its checks
	grant(5)
	_, _, err = slithub_role.ClearCollaboratorRole(ctx, cron, repo, usr(t, 5), nil)
	assert.Error(t, err)
	a, err = slithub_role_model.GetAssignment(ctx, slithub_role_model.ScopeRepo, 3, slithub_role_model.PrincipalUser, 5)
	require.NoError(t, err)
	assert.NotNil(t, a)
}

// X21a finding 10: a team maintainer adds organisation members only, through the service too.
func TestInviteMaintainerAddsMembersOnly(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	maintainer := usr(t, 4) // member of team 2, not an owner
	require.NoError(t, db.Insert(ctx, &slithub_team_model.TeamMaintainer{TeamID: 2, UID: maintainer.ID, OrgID: 3}))
	_, err := Invite(ctx, maintainer, teamTarget(t), "user8", "", time.Time{})
	assert.Equal(t, http.StatusUnprocessableEntity, status(err))
	assert.ErrorContains(t, err, "team maintainers add organisation members only")
	member, err := organization.IsOrganizationMember(ctx, 3, 8)
	require.NoError(t, err)
	assert.False(t, member)
	mailOn(t)
	_, err = Invite(ctx, maintainer, teamTarget(t), "new@example.com", "", time.Time{})
	require.NoError(t, err, "the e-mail invitation stays")
}
