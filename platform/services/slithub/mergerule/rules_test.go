// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergerule

import (
	"context"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	mergerule_model "gitea.dev/models/slithub/mergerule"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// repo3 of org3 (private): user 2 owns org3; team1 (write) holds repo3 with members 2 and 4; user 5 is an outsider.
func prepare(t *testing.T) (*repo_model.Repository, *user_model.User) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace(nil)
	return unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}), user(t, 2)
}

func user(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func events(t *testing.T, action audit_model.Action) int64 {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

func opts(name string, required int, users, teams []string, branches ...string) Options {
	return Options{Name: &name, RequiredApprovals: &required, Users: &users, Teams: &teams, Branches: &branches}
}

func TestCreateRule(t *testing.T) {
	repo, admin := prepare(t)
	ctx := t.Context()
	refused := func(o Options, sentinel error, text string) {
		t.Helper()
		_, err := Create(ctx, admin, repo, o)
		require.ErrorIs(t, err, sentinel)
		assert.Equal(t, text, err.Error())
	}
	bad := util.ErrUnprocessableContent
	refused(opts("", 0, nil, nil), bad, "name: rule required")
	name := "a"
	refused(Options{Name: &name}, bad, "required_approvals: rule required")
	refused(opts("a", 101, nil, nil), bad, "required_approvals: rule range: 0 to 100")
	refused(opts("a", 0, nil, nil, ""), bad, "branches: rule required: a pattern is empty")
	refused(opts("a", 0, nil, nil, "release/["), bad, "branches: rule pattern: release/[ is not a valid pattern")
	for _, who := range []string{"nosuchuser", "user5"} { // unknown and without access: the same text
		refused(opts("a", 0, []string{who}, nil), bad, "users: rule access: "+who+" does not exist or cannot read change requests of this repository")
	}
	for _, team := range []string{"nosuchteam", "test_team"} { // unknown and without the repository
		refused(opts("a", 0, nil, []string{team}), bad, "teams: rule access: "+team+" is not a team of org3 with access to this repository")
	}
	refused(opts("a", 3, nil, []string{"team1"}), bad, "required_approvals: rule eligible: 2 eligible approvers, 3 required")
	refused(opts("a", 0, make([]string, 51), nil), bad, "users: rule length: at most 50 users and teams")

	_, err := Create(ctx, user(t, 4), repo, opts("a", 0, nil, nil))
	require.ErrorIs(t, err, util.ErrPermissionDenied, "a writer")
	assert.Zero(t, events(t, ActionCreate))

	_, err = slithub_setting.Set(ctx, user(t, 1), slithub_setting.ScopeInstance(), registry.KeyApprovalsRuleMaxRequired, int64(1))
	require.NoError(t, err)
	refused(opts("a", 2, nil, []string{"team1"}), bad, "required_approvals: rule range: 0 to 1")
	_, err = Create(ctx, admin, repo, opts("a", 1, nil, []string{"team1"}))
	require.NoError(t, err)
	assert.EqualValues(t, 1, events(t, ActionCreate))
	refused(opts("A", 0, nil, nil), util.ErrAlreadyExist, "name: rule unique: a rule named a exists")

	refused(opts(strings.Repeat("n", 101), 0, nil, nil), bad, "name: rule length: at most 100 characters")
	long := "branches: rule length: at most 20 patterns of at most 255 characters"
	refused(opts("b", 0, nil, nil, slices.Repeat([]string{"x"}, 21)...), bad, long)
	refused(opts("b", 0, nil, nil, strings.Repeat("x", 256)), bad, long)
	for i := 1; i < 50; i++ {
		_, err = Create(ctx, admin, repo, opts("r"+strconv.Itoa(i), 0, nil, nil))
		require.NoError(t, err)
	}
	refused(opts("b", 0, nil, nil), bad, "name: rule count: at most 50 approval rules")
}

func TestUpdateDeleteRule(t *testing.T) {
	repo, admin := prepare(t)
	ctx := t.Context()
	rule, err := Create(ctx, admin, repo, opts("a", 1, []string{"user4"}, []string{"team1"}))
	require.NoError(t, err)

	moved := *repo
	moved.OwnerID = 6
	before, err := View(ctx, &moved, rule)
	require.NoError(t, err)
	assert.Empty(t, before.Teams, "a team of a former owner is not named")

	_, err = Update(ctx, admin, repo, rule.ID, Options{})
	require.NoError(t, err)
	assert.Zero(t, events(t, ActionUpdate), "a change of nothing records nothing")

	users, teams := []string{"user4"}, []string{}
	_, err = Update(ctx, admin, repo, rule.ID, Options{Users: &users, Teams: &teams})
	require.NoError(t, err)
	assert.EqualValues(t, 1, events(t, ActionUpdate))
	v, err := View(ctx, repo, rule)
	require.NoError(t, err)
	assert.Equal(t, []string{"user4"}, v.Users)
	assert.Empty(t, v.Teams)

	_, err = Update(ctx, admin, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 5}), rule.ID, Options{})
	require.ErrorIs(t, err, util.ErrNotExist)
	require.NoError(t, Delete(ctx, admin, repo, rule.ID))
	assert.EqualValues(t, 1, events(t, ActionDelete))
	_, err = Get(ctx, admin, repo, rule.ID)
	assert.ErrorIs(t, err, util.ErrNotExist)
}

func TestCanResolve(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	// issue 3: open change request of repository 1 (public, poster 1, target master), owner user2
	issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 3})
	require.NoError(t, issue.LoadRepo(ctx))
	can := func(id int64) bool {
		ok, err := CanResolve(ctx, issue, user(t, id))
		require.NoError(t, err)
		return ok
	}
	protect := &git_model.ProtectedBranch{RepoID: 1, RuleName: "master", EnableApprovalsWhitelist: true}
	require.NoError(t, git_model.UpdateProtectBranch(ctx, issue.Repo, protect, git_model.WhitelistOptions{}))
	protect.ApprovalsWhitelistUserIDs = []int64{5}
	_, err := db.GetEngine(ctx).ID(protect.ID).Cols("approvals_whitelist_user_i_ds").Update(protect)
	require.NoError(t, err)

	assert.True(t, can(1), "poster")
	assert.True(t, can(2), "writer")
	assert.False(t, can(5), "a reader on the approvals allow list and in no rule")
	require.NoError(t, insertRule(ctx, "other", 4, "release/*"))
	assert.False(t, can(4), "the rule's branch pattern does not match")
	require.NoError(t, insertRule(ctx, "here", 4))
	assert.True(t, can(4), "eligible approver of an applicable rule")
	assert.False(t, can(5))
	issue.Repo.IsArchived = true
	assert.False(t, can(4), "archived")
}

func TestOrgSettings(t *testing.T) {
	_, owner := prepare(t)
	ctx := t.Context()
	org := user(t, 3)
	checked := func() map[string]bool {
		v, err := OrgSettingsView(ctx, owner, org)
		require.NoError(t, err)
		require.NotNil(t, v)
		m := map[string]bool{}
		for _, r := range v.Rows {
			m[r.Key] = r.Checked
		}
		return m
	}
	save := func(doer *user_model.User, marker bool, keys ...string) bool {
		form := url.Values{}
		if marker {
			form.Set("slithub_org_approvals", "1")
		}
		for _, k := range keys {
			form.Set(k, "on")
		}
		changed, err := SaveOrgSettings(ctx, doer, org, form)
		require.NoError(t, err)
		return changed
	}
	s := slithub_setting.ScopeOfOrg(org)

	assert.False(t, save(owner, false, registry.KeyMergeThreadsResolved), "no marker, no write")
	assert.False(t, save(user(t, 4), true, registry.KeyMergeThreadsResolved), "a member who is no owner")
	assert.True(t, save(owner, true, registry.KeyMergeThreadsResolved, registry.KeyApprovalsKeepOnPush))
	assert.True(t, checked()[registry.KeyMergeThreadsResolved])
	assert.True(t, checked()[registry.KeyApprovalsKeepOnPush])
	eff := registry.Resolve(registry.KeyApprovalsKeepOnPush, s)
	assert.Equal(t, registry.ScopeOrg, eff.LockedAt)
	assert.Equal(t, false, eff.Value, "the enforcing value of a removal box is keep=false")

	assert.True(t, save(owner, true))
	assert.False(t, checked()[registry.KeyMergeThreadsResolved])
	assert.Empty(t, registry.Resolve(registry.KeyMergeThreadsResolved, s).LockedAt)

	_, err := slithub_setting.Lock(ctx, user(t, 1), slithub_setting.ScopeInstance(), registry.KeyMergeThreadsResolved)
	require.NoError(t, err)
	v, err := OrgSettingsView(ctx, owner, org)
	require.NoError(t, err)
	assert.Equal(t, OrgRow{Key: registry.KeyMergeThreadsResolved, Label: "slithub.org_approvals.threads_resolved", Disabled: true, LockedBy: "instance"}, v.Rows[2])
	assert.False(t, save(owner, true, registry.KeyMergeThreadsResolved), "an instance-locked key is skipped")

	v, err = OrgSettingsView(ctx, user(t, 4), org)
	require.NoError(t, err)
	assert.Nil(t, v, "a non-owner has no view")

	grouptree.Replace([]grouptree.Node{{OrgID: org.ID, ParentID: 6, Segment: "sub", Depth: 2}}, map[int64]string{6: "org6"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	v, err = OrgSettingsView(ctx, user(t, 1), org)
	require.NoError(t, err)
	assert.Nil(t, v, "a subgroup has no view")
}

func TestAfterResolve(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	var queued []int64
	t.Cleanup(test.MockVariableValue(&startAutoMergeCheck, func(_ context.Context, pr *issues_model.PullRequest) { queued = append(queued, pr.ID) }))
	AfterResolve(t.Context(), &issues_model.Comment{IssueID: 3})
	assert.Equal(t, []int64{2}, queued)
}

func insertRule(ctx context.Context, name string, userID int64, branches ...string) error {
	return mergerule_model.InsertRule(ctx, &mergerule_model.Rule{RepoID: 1, Name: name, RequiredApprovals: 1, Branches: branches}, []int64{userID}, nil)
}
