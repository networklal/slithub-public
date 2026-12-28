// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actionvar

import (
	"context"

	actions_model "gitea.dev/models/actions"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	branchrule_model "gitea.dev/models/slithub/branchrule"
	slithub_mergequeue_model "gitea.dev/models/slithub/mergequeue" // slithub: BR-CR-05-017
	slithub_setting_model "gitea.dev/models/slithub/setting"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// ProtectedRunnerLabel marks a runner as protected: it takes only the jobs ProtectedAllowed admits
// (contract W18-CR0608 D9, BR-CR-06-013). It is set by whoever registers the runner.
const ProtectedRunnerLabel = "slithub-protected"

func init() {
	actions_model.SlithubMayPick = MayPick
}

// ProtectedAllowed reports whether a run may use protected variables and protected runners (D8):
//   - a run of a branch: when the branch is protected (the rule of the base);
//   - a run of a change request (refs/pull/<n>/head, any event): when the switch actions.pull_protected_variables_runners
//     holds at its repository, the change request is in the same repository (not a fork run, not AGit), a branch
//     protection rule matches its head and its base branch, and both the user who started the run and the poster of
//     the change request can push or merge to the base branch;
//   - any other ref, tags included: false.
//
// An error of the change-request path counts as false and is logged; a lookup error of the branch path is returned.
func ProtectedAllowed(ctx context.Context, run *actions_model.ActionRun) (bool, error) {
	ref := git.RefName(run.Ref)
	if slithub_mergequeue_model.IsQueueRef(ref) { // slithub: BR-CR-05-017 a queue branch is never protected: it holds unmerged content
		return false, nil // slithub: BR-CR-05-017
	} // slithub: BR-CR-05-017
	if ref.IsBranch() {
		if !git.IsValidRefPattern(ref.BranchName()) { // a name like main^2~1 resolves to an ancestor commit, never a branch tip
			return false, nil
		}
		return branchrule_model.GuardedBranch(ctx, run.RepoID, ref.BranchName()) // slithub: BR-REPO-05-001 the default rule grants nothing
	}
	index, ok := ref.PullIndex()
	if !ok {
		return false, nil
	}
	allowed, err := pullAllowed(ctx, run, index)
	if err != nil {
		log.Warn("slithub protected variables: run %d of %s denied: %v", run.ID, run.Ref, err)
		return false, nil
	}
	return allowed, nil
}

func pullAllowed(ctx context.Context, run *actions_model.ActionRun, index int64) (bool, error) {
	if run.IsForkPullRequest {
		return false, nil
	}
	if err := run.LoadRepo(ctx); err != nil {
		return false, err
	}
	s, err := slithub_setting.ScopeOfRepo(ctx, run.Repo)
	if err != nil {
		return false, err
	}
	if !registry.Bool(registry.KeyActionsPullProtected, s) { // read at each use (R9)
		return false, nil
	}
	pr, err := issues_model.GetPullRequestByIndex(ctx, run.RepoID, index)
	if err != nil {
		return false, err
	}
	if pr.Flow != issues_model.PullRequestFlowGithub || pr.HeadRepoID != run.RepoID || pr.BaseRepoID != run.RepoID {
		return false, nil
	}
	if head, err := branchrule_model.GuardedRule(ctx, run.RepoID, pr.HeadBranch); err != nil || head == nil {
		return false, err
	}
	base, err := branchrule_model.GuardedRule(ctx, run.RepoID, pr.BaseBranch)
	if err != nil || base == nil {
		return false, err
	}
	// the run's starter and the change request's poster must both push or merge: a maintainer's review, label or
	// reopen starts a run of the poster's head commit (RV-4)
	if err := pr.LoadIssue(ctx); err != nil {
		return false, err
	}
	for _, id := range []int64{run.TriggerUserID, pr.Issue.PosterID} {
		if ok, err := canPushOrMerge(ctx, run.Repo, base, id); err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

func canPushOrMerge(ctx context.Context, repo *repo_model.Repository, base *git_model.ProtectedBranch, userID int64) (bool, error) {
	if userID <= 0 { // a system user (ghost, Actions bot) holds no permission
		return false, nil
	}
	user, err := user_model.GetUserByID(ctx, userID)
	if err != nil {
		return false, err
	}
	perm, err := access_model.GetIndividualUserRepoPermission(ctx, repo, user)
	if err != nil {
		return false, err
	}
	return base.CanUserPush(ctx, user, perm) || git_model.IsUserMergeWhitelisted(ctx, base, user.ID, perm), nil
}

// MayPick is the pick filter of CreateTaskForRunner (D9): a runner without the protected label takes any job;
// one with it takes a job only when ProtectedAllowed holds for the job's run. An error refuses.
func MayPick(ctx context.Context, runner *actions_model.ActionRunner, job *actions_model.ActionRunJob) bool {
	if !util.SliceContainsString(runner.AgentLabels, ProtectedRunnerLabel, true) {
		return true
	}
	if err := job.LoadRun(ctx); err != nil {
		log.Warn("slithub protected runner %d: job %d refused: %v", runner.ID, job.ID, err)
		return false
	}
	ok, err := ProtectedAllowed(ctx, job.Run)
	if err != nil {
		log.Warn("slithub protected runner %d: job %d refused: %v", runner.ID, job.ID, err)
		return false
	}
	return ok
}

// CopyDefaults copies the switch of D6 into a new repository from the nearest stored row of the owner organisation,
// its ancestor groups, then the instance (D7, RV-6). Nothing is copied without a row, or under a lock above (the lock
// decides; X-12, N2). A failed copy leaves the default, which is off.
func CopyDefaults(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) error {
	s, err := slithub_setting.ScopeOfRepo(ctx, repo)
	if err != nil {
		return err
	}
	if registry.Resolve(registry.KeyActionsPullProtected, s).LockedAt != "" {
		return nil
	}
	cands := []registry.Scope{}
	if s.OrgID != 0 {
		cands = append(cands, registry.Scope{Kind: registry.ScopeOrg, ID: s.OrgID})
		for _, g := range s.Groups { // nearest ancestor first
			cands = append(cands, registry.Scope{Kind: registry.ScopeOrg, ID: g})
		}
	}
	cands = append(cands, slithub_setting.ScopeInstance())
	for _, c := range cands {
		row, has, err := slithub_setting_model.Get(ctx, c.Kind, c.ID, registry.KeyActionsPullProtected)
		if err != nil {
			return err
		}
		if !has {
			continue
		}
		v, ok := row.Decode()
		if !ok {
			continue // an undecodable row is skipped, as the cache load does
		}
		return slithub_setting.SetMany(ctx, doer, s, map[string]any{registry.KeyActionsPullProtected: v})
	}
	return nil
}
