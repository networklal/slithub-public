// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actionvar

import (
	"testing"

	actions_model "gitea.dev/models/actions"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	policy_model "gitea.dev/models/slithub/policy"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtures: repository 1 belongs to user2 with the change requests 2 (branch1 into master) and 3 (branch2 into
// master) in it; user4 holds no permission on it; repository 10 has the change request 1 from the fork 11; user1
// is a site administrator.
func prepareProtected(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor), new(slithub_setting_model.Setting)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	require.NoError(t, slithub_setting_model.Load(t.Context()))
	t.Cleanup(func() { registry.Replace(nil) })
}

func switchOn(repoID int64, on bool) {
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: repoID, Key: registry.KeyActionsPullProtected, Value: on}})
}

func rule(t *testing.T, repoID int64, name string, mod func(*git_model.ProtectedBranch)) {
	pb := &git_model.ProtectedBranch{RepoID: repoID, RuleName: name, CanPush: true}
	if mod != nil {
		mod(pb)
	}
	require.NoError(t, db.Insert(t.Context(), pb))
}

func allowed(t *testing.T, run *actions_model.ActionRun) bool {
	ok, err := ProtectedAllowed(t.Context(), run)
	require.NoError(t, err)
	return ok
}

func TestProtectedAllowed(t *testing.T) {
	prepareProtected(t)
	ctx := t.Context()
	pull := func(ref string, user int64) *actions_model.ActionRun {
		return &actions_model.ActionRun{RepoID: 1, Ref: ref, TriggerUserID: user}
	}

	// a run of a branch: the protection of the branch decides, as in the base
	rule(t, 1, "master", nil)
	assert.True(t, allowed(t, pull("refs/heads/master", 2)))
	assert.False(t, allowed(t, pull("refs/heads/feature", 2)))
	assert.False(t, allowed(t, pull("refs/tags/v1", 2)), "a tag run never qualifies")
	assert.False(t, allowed(t, pull("refs/pull/2/merge", 2)), "only refs/pull/<n>/head is a change-request ref")

	// a change-request run: the switch is off by default, and a stored false also refuses
	rule(t, 1, "branch1", nil)
	assert.False(t, allowed(t, pull("refs/pull/2/head", 2)), "switch off")
	switchOn(1, false)
	assert.False(t, allowed(t, pull("refs/pull/2/head", 2)), "switch false")
	switchOn(1, true)
	assert.True(t, allowed(t, pull("refs/pull/2/head", 2)), "every condition holds")

	// a missing change request counts as false
	assert.False(t, allowed(t, pull("refs/pull/99/head", 2)))

	// a fork run, and a run the notifier marked as one (AGit runs are marked, notifier_helper.go)
	forkRun := pull("refs/pull/2/head", 2)
	forkRun.IsForkPullRequest = true
	assert.False(t, allowed(t, forkRun))

	// an AGit change request whose head matches a rule never qualifies, even when the run is not marked
	_, err := db.GetEngine(ctx).ID(1).Cols("flow").Update(&issues_model.PullRequest{Flow: issues_model.PullRequestFlowAGit})
	require.NoError(t, err)
	assert.False(t, allowed(t, pull("refs/pull/2/head", 2)), "AGit")
	_, err = db.GetEngine(ctx).ID(1).Cols("flow").Update(&issues_model.PullRequest{Flow: issues_model.PullRequestFlowGithub})
	require.NoError(t, err)
	assert.True(t, allowed(t, pull("refs/pull/2/head", 2)))

	// the head branch must be protected
	assert.False(t, allowed(t, pull("refs/pull/3/head", 2)), "head branch2 unprotected")
	rule(t, 1, "branch2", nil)
	assert.True(t, allowed(t, pull("refs/pull/3/head", 2)))

	// the base branch must be protected
	_, err = db.GetEngine(ctx).Where("repo_id = ? AND branch_name = ?", 1, "master").Delete(new(git_model.ProtectedBranch))
	require.NoError(t, err)
	assert.False(t, allowed(t, pull("refs/pull/2/head", 2)), "base unprotected")

	// the head repository must be the repository of the run
	switchOn(10, true)
	rule(t, 10, "master", nil)
	rule(t, 10, "branch2", nil)
	assert.False(t, allowed(t, &actions_model.ActionRun{RepoID: 10, Ref: "refs/pull/1/head", TriggerUserID: 1}), "head repository 11 differs from 10")
}

// a branch name with revision syntax resolves to an ancestor commit, never to a branch tip
func TestProtectedAllowedRevisionSyntax(t *testing.T) {
	prepareProtected(t)
	rule(t, 1, "*", nil)
	run := func(ref string) *actions_model.ActionRun {
		return &actions_model.ActionRun{RepoID: 1, Ref: ref, TriggerUserID: 2}
	}
	assert.True(t, allowed(t, run("refs/heads/master")))
	assert.False(t, allowed(t, run("refs/heads/master~1")))
	assert.False(t, allowed(t, run("refs/heads/master^2")))
}

func TestProtectedAllowedTriggerUser(t *testing.T) {
	prepareProtected(t)
	switchOn(1, true)
	user4 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	run := func(user int64) *actions_model.ActionRun {
		return &actions_model.ActionRun{RepoID: 1, Ref: "refs/pull/2/head", TriggerUserID: user}
	}
	rule(t, 1, "branch1", nil)
	base := func(mod func(*git_model.ProtectedBranch)) {
		_, err := db.GetEngine(t.Context()).Where("repo_id = ? AND branch_name = ?", 1, "master").Delete(new(git_model.ProtectedBranch))
		require.NoError(t, err)
		rule(t, 1, "master", mod)
	}
	// only the listed users push or merge; the list of each is empty
	poster := func(id int64) { // the poster of change request 2 (issue 2)
		_, err := db.GetEngine(t.Context()).ID(2).Cols("poster_id").Update(&issues_model.Issue{PosterID: id})
		require.NoError(t, err)
	}
	poster(user4.ID)
	base(func(pb *git_model.ProtectedBranch) { pb.EnableWhitelist, pb.EnableMergeWhitelist = true, true })
	assert.False(t, allowed(t, run(user4.ID)), "neither push nor merge")
	assert.False(t, allowed(t, run(-1)), "a system user holds no permission")

	base(func(pb *git_model.ProtectedBranch) {
		pb.EnableWhitelist, pb.WhitelistUserIDs, pb.EnableMergeWhitelist = true, []int64{user4.ID}, true
	})
	assert.True(t, allowed(t, run(user4.ID)), "push only")
	// a maintainer's review starts the run of a poster who cannot push or merge: refused (RV-4)
	poster(1)
	assert.False(t, allowed(t, run(user4.ID)), "the poster cannot push or merge")
	poster(user4.ID)
	base(func(pb *git_model.ProtectedBranch) {
		pb.EnableWhitelist, pb.EnableMergeWhitelist, pb.MergeWhitelistUserIDs = true, true, []int64{user4.ID}
	})
	assert.True(t, allowed(t, run(user4.ID)), "merge only")
	base(nil) // no whitelist: write permission decides, and user4 has none
	assert.False(t, allowed(t, run(user4.ID)), "no permission")
	poster(2)
	assert.True(t, allowed(t, run(2)), "the owner writes")
}

func TestVariablesOfRunPull(t *testing.T) {
	prepareProtected(t)
	ctx := t.Context()
	prot, err := actions_model.InsertVariable(ctx, 0, 1, "PVAR", "secret", "")
	require.NoError(t, err)
	_, err = actions_model.InsertVariable(ctx, 0, 1, "CVAR", "plain", "")
	require.NoError(t, err)
	require.NoError(t, policy_model.ProtectVariable(ctx, prot.ID))
	// the hidden name does not fall back to a lower level (the x3 rule)
	_, err = actions_model.InsertVariable(ctx, 0, 0, "PVAR", "global", "")
	require.NoError(t, err)
	rule(t, 1, "master", nil)
	rule(t, 1, "branch1", nil)
	run := &actions_model.ActionRun{RepoID: 1, Ref: "refs/pull/2/head", TriggerUserID: 2}

	vars, err := VariablesOfRun(ctx, run)
	require.NoError(t, err)
	assert.Equal(t, "plain", vars["CVAR"])
	assert.NotContains(t, vars, "PVAR", "switch off")

	switchOn(1, true)
	vars, err = VariablesOfRun(ctx, run)
	require.NoError(t, err)
	assert.Equal(t, "secret", vars["PVAR"], "a qualifying change-request run")

	run.IsForkPullRequest = true
	vars, err = VariablesOfRun(ctx, run)
	require.NoError(t, err)
	assert.NotContains(t, vars, "PVAR", "a non-qualifying run, without a fall back to the global one")
	assert.Equal(t, "plain", vars["CVAR"])
}

func TestMayPick(t *testing.T) {
	prepareProtected(t)
	ctx := t.Context()
	plain := &actions_model.ActionRunner{AgentLabels: []string{"ubuntu-latest"}}
	protected := &actions_model.ActionRunner{AgentLabels: []string{"ubuntu-latest", ProtectedRunnerLabel}}
	job := func(ref string, user int64) *actions_model.ActionRunJob {
		return &actions_model.ActionRunJob{RepoID: 1, RunID: 5, Run: &actions_model.ActionRun{RepoID: 1, Ref: ref, TriggerUserID: user}}
	}
	// a runner without the label takes every job without a database read (the run of this job does not exist)
	assert.True(t, MayPick(ctx, plain, &actions_model.ActionRunJob{RepoID: 1, RunID: 987654}))

	rule(t, 1, "master", nil)
	rule(t, 1, "branch1", nil)
	assert.True(t, MayPick(ctx, protected, job("refs/heads/master", 2)), "protected branch")
	assert.False(t, MayPick(ctx, protected, job("refs/heads/feature", 2)), "unprotected branch")
	assert.False(t, MayPick(ctx, protected, job("refs/tags/v1", 2)), "tag")
	assert.False(t, MayPick(ctx, protected, job("refs/pull/2/head", 2)), "change request, switch off")
	switchOn(1, true)
	assert.True(t, MayPick(ctx, protected, job("refs/pull/2/head", 2)), "change request, every condition")
	assert.False(t, MayPick(ctx, protected, job("refs/pull/3/head", 2)), "change request, head unprotected")
	// an error refuses: the run of the job cannot be loaded
	assert.False(t, MayPick(ctx, protected, &actions_model.ActionRunJob{RepoID: 1, RunID: 987654}))
	assert.True(t, MayPick(ctx, plain, job("refs/pull/3/head", 2)), "an unprotected runner takes any job")
	// the label matches without regard to case, as CanMatchLabels does
	upper := &actions_model.ActionRunner{AgentLabels: []string{"Slithub-Protected"}}
	assert.False(t, MayPick(ctx, upper, job("refs/heads/feature", 2)), "mixed-case label is still protected")
	// a revision-syntax branch name is refused under a * rule
	rule(t, 1, "*", nil)
	assert.False(t, MayPick(ctx, protected, job("refs/heads/master~1", 2)), "revision syntax")
}

func TestCopyDefaults(t *testing.T) {
	prepareProtected(t)
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	personal := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	orgRepo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	repoScope := func(r *repo_model.Repository) registry.Scope {
		s, err := slithub_setting.ScopeOfRepo(ctx, r)
		require.NoError(t, err)
		return s
	}
	rows := func(r *repo_model.Repository) int64 {
		n, err := db.GetEngine(ctx).Where("scope_kind = ? AND scope_id = ?", "repo", r.ID).Count(new(slithub_setting_model.Setting))
		require.NoError(t, err)
		return n
	}
	key := registry.KeyActionsPullProtected

	// no row: nothing is copied
	require.NoError(t, CopyDefaults(ctx, owner, personal))
	assert.Zero(t, rows(personal))

	// an instance row is copied into a new repository
	require.NoError(t, slithub_setting.SetMany(ctx, admin, slithub_setting.ScopeInstance(), map[string]any{key: true}))
	require.NoError(t, CopyDefaults(ctx, owner, personal))
	assert.Equal(t, int64(1), rows(personal))
	eff := registry.Resolve(key, repoScope(personal))
	assert.Equal(t, true, eff.Value)
	assert.Equal(t, registry.ScopeRepo, eff.Source)

	// the copied row is audited as setting_set
	var events []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Where("action = ?", string(slithub_setting.ActionSet)).Find(&events))
	assert.NotEmpty(t, events)

	// an organisation row wins over the instance row
	require.NoError(t, slithub_setting.SetMany(ctx, admin, slithub_setting.ScopeInstance(), map[string]any{key: false}))
	_, err := slithub_setting.Set(ctx, owner, slithub_setting.ScopeOfOrg(unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})), key, true)
	require.NoError(t, err)
	require.NoError(t, CopyDefaults(ctx, owner, orgRepo))
	assert.Equal(t, true, registry.Resolve(key, repoScope(orgRepo)).Value)

	// a lock above decides: nothing is copied under it, and the copy does not fail (N2)
	_, err = slithub_setting.Lock(ctx, admin, slithub_setting.ScopeInstance(), key)
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Where("scope_kind = ? AND scope_id = ?", "repo", orgRepo.ID).Delete(new(slithub_setting_model.Setting))
	require.NoError(t, err)
	require.NoError(t, slithub_setting_model.Load(ctx))
	require.NoError(t, CopyDefaults(ctx, owner, orgRepo))
	assert.Zero(t, rows(orgRepo))
}

// a queue branch holds unmerged content: no rule makes it protected (contract W18-CR05a, amendment item 3)
func TestQueueRefIsNeverProtected(t *testing.T) {
	prepareProtected(t)
	rule(t, 1, "**", nil)
	assert.False(t, allowed(t, &actions_model.ActionRun{RepoID: 1, Ref: "refs/heads/slithub-queue/pr-1/master"}))
	assert.True(t, allowed(t, &actions_model.ActionRun{RepoID: 1, Ref: "refs/heads/master"}))
}
