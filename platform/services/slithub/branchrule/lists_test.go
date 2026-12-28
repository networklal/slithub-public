// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package branchrule

import (
	"strconv"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_apps_model "gitea.dev/models/slithub/apps"
	branchrule_model "gitea.dev/models/slithub/branchrule"
	"gitea.dev/models/slithub/role"
	"gitea.dev/models/slithub/share"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	api "gitea.dev/modules/structs"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// users of the fixtures without rights on repository 1 (owned by user2)
const (
	writer = int64(4)
	reader = int64(5)
)

type fixture struct {
	repo  *repo_model.Repository
	owner *user_model.User
	rule  *git_model.ProtectedBranch
}

func listsFixture(t *testing.T) fixture {
	repo, owner := prepare(t)
	grant(t, repo.ID, writer, perm.AccessModeWrite)
	grant(t, repo.ID, reader, perm.AccessModeRead)
	rule := &git_model.ProtectedBranch{RepoID: repo.ID, RuleName: "main", CanPush: true, EnableWhitelist: true, EnableMergeWhitelist: true, EnableBypassAllowlist: true}
	require.NoError(t, db.Insert(t.Context(), rule))
	return fixture{repo, owner, rule}
}

func grant(t *testing.T, repoID, userID int64, mode perm.AccessMode) {
	require.NoError(t, db.Insert(t.Context(), &repo_model.Collaboration{RepoID: repoID, UserID: userID, Mode: mode}))
	require.NoError(t, db.Insert(t.Context(), &access_model.Access{RepoID: repoID, UserID: userID, Mode: mode}))
}

func (f fixture) entries(t *testing.T, list, kind string, values ...string) {
	require.NoError(t, branchrule_model.DeleteEntriesByRule(t.Context(), f.rule.ID))
	require.NoError(t, branchrule_model.ReplaceEntries(t.Context(), f.rule.ID, f.repo.ID, list, kind, values))
}

func user(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func (f fixture) perm(t *testing.T, id int64) access_model.Permission {
	p, err := access_model.GetIndividualUserRepoPermission(t.Context(), f.repo, user(t, id))
	require.NoError(t, err)
	return p
}

func (f fixture) push(t *testing.T, id int64) bool {
	return PushListed(t.Context(), f.rule, user(t, id), f.perm(t, id))
}

func TestParseListRole(t *testing.T) {
	for in, want := range map[string]string{"Developer": "developer", "maintain": "maintainer", " MAINTAINER ": "maintainer", "owner": "owner", "guest": "", "write": "", "": ""} {
		got, ok := ParseListRole(in)
		assert.Equal(t, want, got, in)
		assert.Equal(t, want != "", ok, in)
	}
}

func TestRank(t *testing.T) {
	f := listsFixture(t)
	f.rule.Repo = f.repo
	_, err := role.SetAssignment(t.Context(), &role.Assignment{TargetType: role.ScopeRepo, TargetID: f.repo.ID, PrincipalType: role.PrincipalUser, PrincipalID: 8, RoleKey: role.KeyMaintain, CreatedBy: f.owner.ID})
	require.NoError(t, err)
	grant(t, f.repo.ID, 8, perm.AccessModeRead)
	maintain, _ := role.Predefined(role.KeyMaintain)
	for id, want := range map[int64]int{8: maintain.Rank, reader: 0, writer: 6, f.owner.ID: 8, 1: 8} {
		got, err := rank(t.Context(), f.rule, user(t, id), f.perm(t, id))
		require.NoError(t, err)
		if want == 0 {
			assert.Less(t, got, 6, "user %d", id)
		} else {
			assert.Equal(t, want, got, "user %d", id)
		}
	}
}

func TestPushListed(t *testing.T) {
	f := listsFixture(t)
	ctx := t.Context()

	f.entries(t, branchrule_model.ListPush, branchrule_model.KindRole, "maintainer")
	assert.False(t, f.push(t, writer), "role below")
	assert.True(t, f.push(t, f.owner.ID), "role above")
	f.entries(t, branchrule_model.ListPush, branchrule_model.KindRole, "developer")
	assert.True(t, f.push(t, writer), "role at")
	assert.False(t, f.push(t, reader), "no code write")
	assert.False(t, PushListed(ctx, f.rule, user_model.NewActionsUser(), f.perm(t, writer)), "the Actions job user")
	assert.False(t, PushListed(ctx, f.rule, user_model.NewDeployKeyUser(), f.perm(t, writer)), "the deploy key user")

	// group 3 has user4 and user2 as members and reaches repository 1 by a share only
	f.entries(t, branchrule_model.ListPush, branchrule_model.KindGroup, "3")
	assert.False(t, f.push(t, writer), "no access")
	s := &share.Share{Kind: share.KindRepo, TargetID: f.repo.ID, GroupID: 3, MaxRole: "developer"}
	require.NoError(t, db.Insert(ctx, s))
	assert.True(t, f.push(t, writer), "direct member of a group with a share")
	assert.False(t, f.push(t, 1), "not a member")
	assert.False(t, f.push(t, reader), "no code write")
	s.ExpiresUnix = 1
	_, err := db.GetEngine(ctx).ID(s.ID).Cols("expires_unix").Update(s)
	require.NoError(t, err)
	assert.False(t, f.push(t, writer), "ended share")

	app := &slithub_apps_model.App{OwnerID: f.owner.ID, Name: "a", LowerName: "a", Visibility: "public", BotID: writer}
	require.NoError(t, db.Insert(ctx, app))
	f.entries(t, branchrule_model.ListPush, branchrule_model.KindApp, "999999", "1000000")
	assert.False(t, f.push(t, writer), "deleted app")
	f.entries(t, branchrule_model.ListPush, branchrule_model.KindApp, ids([]int64{app.ID})[0])
	assert.False(t, f.push(t, writer), "not installed")
	inst := &slithub_apps_model.Installation{AppID: app.ID, AccountID: f.owner.ID, Target: slithub_apps_model.TargetUser}
	require.NoError(t, db.Insert(ctx, inst))
	require.NoError(t, db.Insert(ctx, &slithub_apps_model.InstallationRepo{InstallationID: inst.ID, RepoID: f.repo.ID}))
	assert.True(t, f.push(t, writer), "the app's bot")
	assert.False(t, f.push(t, f.owner.ID), "another account")
}

// R-8: the parent of the owner and a share on the owner's group chain give access; only direct members count
func TestPushListedGroupChain(t *testing.T) {
	f := listsFixture(t)
	ctx := t.Context()
	// group 17 owns the repository and has the parent 3 and the child 19
	grouptree.Replace([]grouptree.Node{{OrgID: 17, ParentID: 3, Segment: "org17", Depth: 2}, {OrgID: 19, ParentID: 17, Segment: "org19", Depth: 3}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	owned := *f.repo
	owned.OwnerID, owned.Owner = 17, nil
	f.rule.Repo = &owned
	member := func(groupID int64) {
		_, err := db.GetEngine(ctx).Where("uid = ?", writer).Delete(new(organization.OrgUser))
		require.NoError(t, err)
		require.NoError(t, db.Insert(ctx, &organization.OrgUser{UID: writer, OrgID: groupID}))
	}
	listed := func(groupID int64) bool {
		f.entries(t, branchrule_model.ListPush, branchrule_model.KindGroup, strconv.FormatInt(groupID, 10))
		return f.push(t, writer)
	}

	member(3)
	assert.True(t, listed(3), "ancestor group")
	assert.False(t, listed(17), "member of the parent of the listed group")
	member(19)
	assert.False(t, listed(17), "member of a child of the listed group")
	member(17)
	assert.True(t, listed(17))

	member(6)
	assert.False(t, listed(6), "no share")
	require.NoError(t, db.Insert(ctx, &share.Share{Kind: share.KindGroup, TargetID: 3, GroupID: 6, MaxRole: "developer"}))
	assert.True(t, listed(6), "share on an ancestor group")
}

// an entry that cannot be read admits nobody, also when a later entry would
func TestListedLookupError(t *testing.T) {
	f := listsFixture(t)
	ctx := t.Context()
	f.rule.EnableWhitelist = false
	for list, check := range map[string]func() bool{
		branchrule_model.ListPush:   func() bool { return f.push(t, writer) },
		branchrule_model.ListMerge:  func() bool { return MergeListed(ctx, f.rule, writer, f.perm(t, writer)) },
		branchrule_model.ListBypass: func() bool { return BypassListed(ctx, f.rule, user(t, writer)) },
	} {
		f.entries(t, list, branchrule_model.KindRole, "developer")
		require.True(t, check(), list)
		f.entries(t, list, branchrule_model.KindGroup, "x")
		require.NoError(t, branchrule_model.ReplaceEntries(ctx, f.rule.ID, f.repo.ID, list, branchrule_model.KindRole, []string{"developer"}))
		assert.False(t, check(), list)
	}
}

func TestMergeListed(t *testing.T) {
	f := listsFixture(t)
	ctx := t.Context()
	merge := func(id int64) bool { return MergeListed(ctx, f.rule, id, f.perm(t, id)) }
	f.entries(t, branchrule_model.ListMerge, branchrule_model.KindRole, "developer")
	assert.True(t, merge(writer))
	assert.False(t, merge(reader))

	f.entries(t, branchrule_model.ListPush, branchrule_model.KindRole, "developer")
	assert.True(t, merge(writer), "push list member")
	f.rule.EnableWhitelist = false
	assert.False(t, merge(writer), "an open push adds nobody")

	f.rule.EnableWhitelist, f.rule.WhitelistUserIDs = true, []int64{reader, writer}
	require.NoError(t, branchrule_model.DeleteEntriesByRule(ctx, f.rule.ID))
	assert.True(t, merge(writer), "base push list")
	assert.False(t, merge(reader), "a base push list user with read access only")
	assert.False(t, merge(1), "on neither list")
	assert.False(t, MergeListed(ctx, f.rule, user_model.ActionsUserID, f.perm(t, writer)))
}

func TestBypass(t *testing.T) {
	f := listsFixture(t)
	ctx := t.Context()
	listed := func(id int64) bool { return BypassListed(ctx, f.rule, user(t, id)) }
	may := func(id int64) bool { return MayBypassPush(ctx, f.rule, user(t, id)) }

	for kind, value := range map[string]string{branchrule_model.KindUser: ids([]int64{writer})[0], branchrule_model.KindRole: "developer", branchrule_model.KindTeam: "2"} {
		f.entries(t, branchrule_model.ListBypassPR, kind, value)
		assert.True(t, listed(writer), kind)
		assert.False(t, may(writer), "pull requests only: %s", kind)
	}
	f.entries(t, branchrule_model.ListBypass, branchrule_model.KindRole, "developer")
	assert.True(t, listed(writer))
	assert.True(t, may(writer))
	assert.False(t, listed(reader), "no code write")
	assert.False(t, may(reader))
	assert.False(t, MayBypassPush(ctx, f.rule, user_model.NewActionsUser()))

	require.NoError(t, branchrule_model.DeleteEntriesByRule(ctx, f.rule.ID))
	assert.False(t, may(f.owner.ID), "the owner outside the list")
	assert.False(t, may(1), "a site administrator outside the list")
	f.rule.BypassAllowlistUserIDs = []int64{writer}
	assert.True(t, may(writer), "base bypass list")
	f.rule.EnableBypassAllowlist = false
	assert.False(t, may(writer))
}

func TestValidate(t *testing.T) {
	f := listsFixture(t)
	yes := true
	for want, form := range map[string]*api.CreateBranchProtectionOption{
		`push_whitelist_roles: unknown role "guest"; use developer, maintainer or owner`: {PushWhitelistRoles: []string{"guest"}},
		`push_whitelist_groups: group "nosuch" does not exist`:                           {PushWhitelistGroups: []string{"nosuch"}},
		`merge_whitelist_groups: group "org3" has no access to this repository`:          {MergeWhitelistGroups: []string{"org3"}},
		`bypass_allowlist_apps: app 999999 is not installed on this repository`:          {BypassAllowlistApps: []int64{999999}},
		`merge_whitelist_deploy_keys: deploy keys may be added to the push list only`:    {MergeWhitelistDeployKeys: &yes},
	} {
		_, err := ValidateCreate(t.Context(), f.repo, f.owner, form)
		require.Error(t, err, want)
		assert.Equal(t, want, err.Error())
		assert.True(t, IsInvalid(err), want)
	}
	_, err := ValidateCreate(t.Context(), f.repo, f.owner, &api.CreateBranchProtectionOption{BypassPullRequestOnlyUsernames: []string{"nosuch"}})
	assert.True(t, IsInvalid(err), "unknown user")

	// a private group the caller cannot see answers as an unknown name
	_, err = db.GetEngine(t.Context()).Exec("UPDATE `user` SET visibility = ? WHERE id = ?", api.VisibleTypePrivate, 3)
	require.NoError(t, err)
	_, err = ValidateCreate(t.Context(), f.repo, user(t, reader), &api.CreateBranchProtectionOption{PushWhitelistGroups: []string{"org3"}})
	assert.EqualError(t, err, `push_whitelist_groups: group "org3" does not exist`)

	got, err := ValidateEdit(t.Context(), f.repo, f.owner, &api.EditBranchProtectionOption{PushWhitelistRoles: []string{"Maintain", "maintainer"}, MergeWhitelistRoles: []string{}})
	require.NoError(t, err)
	assert.Equal(t, Changes{"push_whitelist_roles": {"maintainer"}, "merge_whitelist_roles": {}}, got, "absent fields are not in the changes")
}

func TestSaveEntries(t *testing.T) {
	f := listsFixture(t)
	ctx := t.Context()
	save := func(c Changes) { require.NoError(t, SaveEntries(ctx, f.owner, f.repo, f.rule, c)) }
	sets := func() []*audit_model.Event { return events(t, ActionBranchRuleActorSet) }

	save(Changes{"push_whitelist_roles": {"owner"}, "bypass_pull_request_only_usernames": ids([]int64{writer})})
	require.Len(t, sets(), 1)
	assert.Contains(t, sets()[0].Metadata, `"push_whitelist_roles":["owner"]`)
	assert.Contains(t, sets()[0].Metadata, `"bypass_pull_request_only_usernames":["user4"]`)
	save(Changes{"push_whitelist_roles": {"owner"}})
	save(nil)
	assert.Len(t, sets(), 1, "nothing changed")

	out := &api.BranchProtection{}
	FillProtection(ctx, f.rule, out)
	assert.Equal(t, []string{"owner"}, out.PushWhitelistRoles)
	assert.Equal(t, []string{}, out.MergeWhitelistRoles)
	assert.Equal(t, []int64{}, out.PushWhitelistApps)

	f.rule.CanPush = false // "no one" clears the push list
	save(nil)
	require.Len(t, sets(), 2)
	FillProtection(ctx, f.rule, out)
	assert.Empty(t, out.PushWhitelistRoles)
	assert.Equal(t, []string{"user4"}, out.BypassPullRequestOnlyUsernames)

	_, err := branchrule_model.DeleteUserEntries(ctx, writer)
	require.NoError(t, err)
	require.NoError(t, branchrule_model.DeleteTeamEntries(ctx, 2))
	assert.Len(t, sets(), 2, "removal with a user or team writes none")
}

func TestRecordBypass(t *testing.T) {
	f := listsFixture(t)
	require.NoError(t, RecordBypass(t.Context(), f.owner, f.repo, f.rule, "refs/heads/main", "push"))
	got := events(t, ActionBranchRuleBypass)
	require.Len(t, got, 1)
	assert.Contains(t, got[0].Metadata, `"after":{`)
	assert.Contains(t, got[0].Metadata, `"mode":"push"`)
	assert.Contains(t, got[0].Metadata, `"ref":"refs/heads/main"`)
	assert.Equal(t, f.owner.ID, got[0].ActorID)

	_, err := db.GetEngine(t.Context()).Exec("DELETE FROM slithub_audit_chain_head")
	require.NoError(t, err)
	assert.Error(t, RecordBypass(t.Context(), f.owner, f.repo, f.rule, "refs/heads/main", "push"), "a write error is returned")
}
