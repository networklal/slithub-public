// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package groupdeletion

import (
	"errors"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_apps_model "gitea.dev/models/slithub/apps"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	slithub_group_model "gitea.dev/models/slithub/group"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	org_service "gitea.dev/services/org"
	slithub_apps "gitea.dev/services/slithub/apps"
	slithub_credential "gitea.dev/services/slithub/credential"
	slithub_group "gitea.dev/services/slithub/group"
	slithub_token "gitea.dev/services/slithub/token"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T) (admin, owner *user_model.User) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	require.NoError(t, slithub_group_model.Load(t.Context()))
	t.Cleanup(func() { registry.Replace(nil); grouptree.SetPending(nil) })
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1}), unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
}

func newOrg(t *testing.T, owner *user_model.User, name string) *organization.Organization {
	org := &organization.Organization{Name: name, Visibility: structs.VisibleTypePublic, Description: "d " + name, Type: user_model.UserTypeOrganization, IsActive: true}
	require.NoError(t, organization.CreateOrganization(t.Context(), org, owner))
	return org
}

func newRepo(t *testing.T, owner int64, name string, archived bool) *repo_model.Repository {
	r := &repo_model.Repository{OwnerID: owner, Name: name, LowerName: name, IsArchived: archived}
	_, err := db.GetEngine(t.Context()).Insert(r)
	require.NoError(t, err)
	return r
}

func archived(t *testing.T, id int64) bool {
	return unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id}).IsArchived
}

func lastEvent(t *testing.T, action audit_model.Action) (*audit_model.Event, map[string]any) {
	e := &audit_model.Event{}
	has, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Desc("id").Get(e)
	require.NoError(t, err)
	require.True(t, has, action)
	md := map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(e.Metadata), &md))
	return e, md
}

func ruleOf(t *testing.T, err error) string {
	var re *slithub_group.RuleError
	require.True(t, errors.As(err, &re), "%v", err)
	return re.Rule
}

func TestSoftDeleteRestore(t *testing.T) {
	_, owner := prepare(t)
	ctx := t.Context()
	org := newOrg(t, owner, "s11-soft")
	open := newRepo(t, org.ID, "open", false)
	before := newRepo(t, org.ID, "before", true)

	// a member of a read team is not an owner (user 4 is not a member at all: org is public, so 403)
	stranger := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	assert.Equal(t, RuleOwner, ruleOf(t, SoftDelete(ctx, stranger, org)))
	assert.ErrorIs(t, SoftDelete(ctx, nil, org), util.ErrNotExist)

	require.NoError(t, SoftDelete(ctx, owner, org))
	d, err := Get(ctx, owner, org)
	require.NoError(t, err)
	assert.InDelta(t, float64(30*secondsPerDay), float64(d.DueUnix-d.DeletedUnix), 1)
	assert.True(t, archived(t, open.ID))
	assert.True(t, grouptree.IsPendingDeletion(org.ID))
	_, md := lastEvent(t, ActionGroupDelete)
	assert.Equal(t, "active", md["before"].(map[string]any)["state"])
	assert.Equal(t, "pending_deletion", md["after"].(map[string]any)["state"])
	assert.EqualValues(t, 1, md["after"].(map[string]any)["archived_repositories"])

	// read-only
	assert.Equal(t, slithub_group.RulePendingDeletion, ruleOf(t, SoftDelete(ctx, owner, org)))
	assert.ErrorIs(t, repo_model.SetArchiveRepoState(ctx, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: open.ID}), false), util.ErrAlreadyExist)
	assert.True(t, archived(t, open.ID))
	assert.ErrorIs(t, slithub_group.ClaimRepoName(ctx, org.AsUser(), "new"), util.ErrAlreadyExist)

	// restore
	assert.Equal(t, RuleOwner, ruleOf(t, Restore(ctx, stranger, org)))
	require.NoError(t, Restore(ctx, owner, org))
	assert.False(t, archived(t, open.ID))
	assert.True(t, archived(t, before.ID))
	assert.False(t, grouptree.IsPendingDeletion(org.ID))
	_, md = lastEvent(t, ActionGroupRestore)
	assert.Equal(t, "owner", md["after"].(map[string]any)["reason"])
	assert.Equal(t, RuleNotPending, ruleOf(t, Restore(ctx, owner, org)))

	// org-scope retention 0: due at once
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: org.ID, Key: registry.KeyGroupsDeletionRetentionDays, Value: int64(0)}})
	require.NoError(t, SoftDelete(ctx, owner, org))
	d, err = Get(ctx, owner, org)
	require.NoError(t, err)
	assert.Equal(t, d.DeletedUnix, d.DueUnix)
}

// TestRestoreOfAncestorDeletionBySubgroupOwner: an owner of the parent group deletes a subgroup; an owner of the
// subgroup only may restore it, and the restore is recorded with that owner as actor (X8-29 part F, A-90).
func TestRestoreOfAncestorDeletionBySubgroupOwner(t *testing.T) {
	_, owner := prepare(t)
	ctx := t.Context()
	org := newOrg(t, owner, "s11-anc")
	sg, err := slithub_group.CreateSubgroup(ctx, owner, org, slithub_group.CreateOptions{Segment: "child"})
	require.NoError(t, err)
	sgOwner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	sgOwners, err := organization.GetOwnerTeam(ctx, sg.ID)
	require.NoError(t, err)
	require.NoError(t, org_service.AddTeamMember(ctx, sgOwners, sgOwner))

	require.NoError(t, SoftDelete(ctx, owner, sg))
	require.NoError(t, Restore(ctx, sgOwner, sg))
	_, has, err := slithub_group_model.GetDeletion(ctx, sg.ID)
	require.NoError(t, err)
	assert.False(t, has)
	ev, md := lastEvent(t, ActionGroupRestore)
	assert.Equal(t, sgOwner.ID, ev.ActorID)
	assert.Equal(t, sg.ID, ev.ScopeID)
	assert.Equal(t, "owner", md["after"].(map[string]any)["reason"])
}

func setDue(t *testing.T, orgID int64, due timeutil.TimeStamp) {
	_, err := db.GetEngine(t.Context()).Where("org_id = ?", orgID).Cols("due_unix").Update(&slithub_group_model.GroupDeletion{DueUnix: due})
	require.NoError(t, err)
}

func TestPurgeAndRecreate(t *testing.T) {
	admin, owner := prepare(t)
	ctx := t.Context()
	org := newOrg(t, owner, "s11-purge")
	sg, err := slithub_group.CreateSubgroup(ctx, owner, org, slithub_group.CreateOptions{Segment: "child"})
	require.NoError(t, err)
	r1 := newRepo(t, org.ID, "r1", false)
	r2 := newRepo(t, sg.ID, "r2", false)

	assert.Equal(t, RuleNotPending, ruleOf(t, Purge(ctx, owner, org, org.Name)))
	require.NoError(t, SoftDelete(ctx, owner, org))
	// a subgroup below a pending group has no own row
	assert.Equal(t, RuleNotPending, ruleOf(t, Purge(ctx, owner, sg, "s11-purge/child")))
	assert.Equal(t, RuleConfirmPath, ruleOf(t, Purge(ctx, owner, org, org.Name+"-wrong")))
	unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: r1.ID})
	_, has, err := slithub_group_model.GetDeletion(ctx, org.ID)
	require.NoError(t, err)
	assert.True(t, has)

	require.NoError(t, Purge(ctx, owner, org, " "+org.Name+" "))
	unittest.AssertNotExistsBean(t, &repo_model.Repository{ID: r1.ID})
	unittest.AssertNotExistsBean(t, &repo_model.Repository{ID: r2.ID})
	unittest.AssertNotExistsBean(t, &user_model.User{ID: org.ID})
	unittest.AssertNotExistsBean(t, &user_model.User{ID: sg.ID})
	assert.False(t, grouptree.IsSubgroup(sg.ID))
	ev, md := lastEvent(t, ActionGroupPurge)
	b := md["before"].(map[string]any)
	assert.Equal(t, "s11-purge", b["name"])
	assert.EqualValues(t, 1, b["subgroups"])
	assert.EqualValues(t, 2, b["repositories"])
	assert.EqualValues(t, 0, b["parent_id"])
	assert.Equal(t, "owner", md["after"].(map[string]any)["trigger"])

	// recreate
	_, err = Recreate(ctx, owner, ev.ID)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	del, _ := lastEvent(t, ActionGroupDelete)
	_, err = Recreate(ctx, admin, del.ID)
	assert.Equal(t, RuleEvent, ruleOf(t, err))
	assert.ErrorIs(t, err, util.ErrNotExist)
	again, err := Recreate(ctx, admin, ev.ID)
	require.NoError(t, err)
	assert.Equal(t, "s11-purge", again.Name)
	assert.Equal(t, "d s11-purge", again.Description)
	ok, err := organization.IsOrganizationOwner(ctx, again.ID, admin.ID)
	require.NoError(t, err)
	assert.True(t, ok)
	_, rmd := lastEvent(t, ActionGroupRecreate)
	ra := rmd["after"].(map[string]any)
	assert.EqualValues(t, again.ID, ra["org_id"])
	assert.Equal(t, "s11-purge", ra["name"])
	assert.EqualValues(t, ev.ID, ra["from_event_id"])
	_, err = Recreate(ctx, admin, ev.ID)
	assert.Equal(t, RuleTaken, ruleOf(t, err))

	// a subgroup snapshot is refused
	sg2, err := slithub_group.CreateSubgroup(ctx, owner, again, slithub_group.CreateOptions{Segment: "kid"})
	if err != nil { // the admin owns the recreated organisation
		sg2, err = slithub_group.CreateSubgroup(ctx, admin, again, slithub_group.CreateOptions{Segment: "kid"})
	}
	require.NoError(t, err)
	require.NoError(t, SoftDelete(ctx, admin, sg2))
	p, _ := grouptree.PathOf(sg2.ID)
	require.NoError(t, Purge(ctx, admin, sg2, p))
	ev2, _ := lastEvent(t, ActionGroupPurge)
	_, err = Recreate(ctx, admin, ev2.ID)
	assert.Equal(t, RuleRoot, ruleOf(t, err))
}

func TestRunDue(t *testing.T) {
	_, owner := prepare(t)
	ctx := t.Context()
	past := timeutil.TimeStamp(time.Now().Add(-time.Hour).Unix())

	due := newOrg(t, owner, "s11-due")
	require.NoError(t, SoftDelete(ctx, owner, due))
	setDue(t, due.ID, past)
	notDue := newOrg(t, owner, "s11-notdue")
	require.NoError(t, SoftDelete(ctx, owner, notDue))

	lost := newOrg(t, owner, "s11-lost")
	deleter := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	ownersTeam, err := organization.GetOwnerTeam(ctx, lost.ID)
	require.NoError(t, err)
	require.NoError(t, org_service.AddTeamMember(ctx, ownersTeam, deleter))
	repo := newRepo(t, lost.ID, "kept", false)
	require.NoError(t, SoftDelete(ctx, deleter, lost))
	require.NoError(t, org_service.RemoveTeamMember(ctx, ownersTeam, deleter))
	setDue(t, lost.ID, past)

	// deleter account gone: user_service.DeleteUser runs the C2 cleaners, which set deleted_by to 0 (X8-29 part F, A-100)
	gone := newOrg(t, owner, "s11-gone")
	goner := &user_model.User{Name: "s11-goner", Email: "s11-goner@example.com", IsActive: true}
	require.NoError(t, user_model.CreateUser(ctx, goner, &user_model.Meta{}))
	goneOwners, err := organization.GetOwnerTeam(ctx, gone.ID)
	require.NoError(t, err)
	require.NoError(t, org_service.AddTeamMember(ctx, goneOwners, goner))
	require.NoError(t, SoftDelete(ctx, goner, gone))
	require.NoError(t, org_service.RemoveTeamMember(ctx, goneOwners, goner))
	require.NoError(t, user_service.DeleteUser(ctx, goner, false))
	gd, has, err := slithub_group_model.GetDeletion(ctx, gone.ID)
	require.NoError(t, err)
	require.True(t, has)
	assert.Zero(t, gd.DeletedBy)
	setDue(t, gone.ID, past)

	require.NoError(t, RunDue(ctx, nil))
	unittest.AssertNotExistsBean(t, &user_model.User{ID: due.ID})
	_, md := lastEvent(t, ActionGroupPurge)
	assert.Equal(t, "retention", md["after"].(map[string]any)["trigger"])
	unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: notDue.ID})
	_, has, err = slithub_group_model.GetDeletion(ctx, notDue.ID)
	require.NoError(t, err)
	assert.True(t, has)
	for _, o := range []*organization.Organization{lost, gone} {
		unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: o.ID})
		_, has, err = slithub_group_model.GetDeletion(ctx, o.ID)
		require.NoError(t, err)
		assert.False(t, has, o.Name)
	}
	assert.False(t, archived(t, repo.ID))
	_, md = lastEvent(t, ActionGroupRestore)
	assert.Equal(t, "deleter_lost_access", md["after"].(map[string]any)["reason"])
}

// TestPurgeRevokesGroupTokens (X11-33): purging a group revokes the tokens of its group bots and of the project bots
// of its repositories and drops its SCIM group rows.
func TestPurgeRevokesGroupTokens(t *testing.T) {
	_, owner := prepare(t)
	t.Cleanup(test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.org"))
	ctx := t.Context()
	org := newOrg(t, owner, "x11b-purge")
	repo := newRepo(t, org.ID, "x11b-r", false)
	in30 := time.Now().Add(30 * 24 * time.Hour)
	g, err := slithub_credential.CreateResourceToken(ctx, owner, slithub_token.ResourceTokenOptions{Kind: tokenscope.KindGroup, Org: org, Name: "x11b-grp", Role: tokenscope.RoleReporter, ExpiresAt: &in30})
	require.NoError(t, err)
	p, err := slithub_credential.CreateResourceToken(ctx, owner, slithub_token.ResourceTokenOptions{Kind: tokenscope.KindProject, Repo: repo, Name: "x11b-prj", Role: tokenscope.RoleReporter, ExpiresAt: &in30})
	require.NoError(t, err)
	require.NoError(t, slithub_scim_model.Insert(ctx, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindGroup, LocalID: g.Row.TeamID, ExternalID: "x11b-ext"}))

	require.NoError(t, SoftDelete(ctx, owner, org))
	require.NoError(t, Purge(ctx, owner, org, org.Name))
	for _, res := range []*slithub_credential.ResourceTokenResult{g, p} {
		rec, err := slithub_credential_model.GetTokenRecord(ctx, res.Token.ID)
		require.NoError(t, err)
		assert.Positive(t, rec.RevokedUnix, res.Bot.Name)
		assert.False(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: res.Bot.ID}).IsActive, res.Bot.Name)
	}
	n, err := db.GetEngine(ctx).Where("user_id IN (?, ?)", g.Bot.ID, p.Bot.ID).Count(new(tokenscope.ResourceToken))
	require.NoError(t, err)
	assert.Zero(t, n)
	n, err = db.GetEngine(ctx).Where("kind = ? AND local_id = ?", slithub_scim_model.KindGroup, g.Row.TeamID).Count(new(slithub_scim_model.Mapping))
	require.NoError(t, err)
	assert.Zero(t, n)
}

// TestSoftDeleteRefusesOrgWithApps (X13-32, D-116): an organisation that owns apps is refused with 409 rule apps and
// nothing is marked pending; after its apps are deleted the soft delete succeeds.
func TestSoftDeleteRefusesOrgWithApps(t *testing.T) {
	_, owner := prepare(t)
	ctx := t.Context()
	setting.Service.NoReplyAddress = "noreply.example.org"
	org3 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	app, err := slithub_apps.Create(ctx, owner, org3.AsUser(), structs.CreateSlithubAppOption{
		Name: "org3-app", Visibility: "public",
		RedirectURIs: []string{"http://localhost:9/cb"}, DefaultPermissions: map[string]string{"contents": "read"},
	})
	require.NoError(t, err)
	err = SoftDelete(ctx, owner, org3)
	assert.Equal(t, "apps", ruleOf(t, err))
	assert.ErrorIs(t, err, util.ErrAlreadyExist)
	assert.Contains(t, err.Error(), "org3-app")
	_, pending, err := slithub_group_model.GetDeletion(ctx, org3.ID)
	require.NoError(t, err)
	assert.False(t, pending)
	require.NoError(t, slithub_apps.Delete(ctx, owner, app.ID))
	unittest.AssertNotExistsBean(t, &slithub_apps_model.App{ID: app.ID})
	require.NoError(t, SoftDelete(ctx, owner, org3))
}
