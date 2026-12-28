// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pull // slithub: BR-CR-04-020

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	perm_model "gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	pull_model "gitea.dev/models/pull"
	repo_model "gitea.dev/models/repo"
	mergerule_model "gitea.dev/models/slithub/mergerule"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/slithub/gittest"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const pullRefOf2, branchOf2 = "refs/pull/3/head", "refs/heads/branch2"

// x23a is change request 2 of repository 1 (branch2 into master, author 1) with a head above master and user 4 as
// a writer who reviews it. No push job runs for the refs a test moves.
type x23a struct {
	t            *testing.T
	repo         *gittest.Repo
	master, head string
	reviewer     *user_model.User
	owner        *user_model.User
}

func newX23a(t *testing.T) *x23a {
	unittest.PrepareTestEnv(t)
	t.Cleanup(func() { unittest.PrepareTestEnv(t) })
	registry.Replace(nil)
	t.Cleanup(func() { registry.Replace(nil) })
	t.Cleanup(test.MockVariableValue(&AddPullRequestToCheckQueue, func(int64) {}))
	ctx := t.Context()
	f := &x23a{t: t, repo: gittest.Open(t, "user2/repo1.git")}
	f.master = f.repo.Commit(f.repo.ID("refs/heads/master"), map[string]string{"a.txt": "one"})
	f.repo.Set(f.master, "refs/heads/master")
	f.head = f.repo.Commit(f.master, map[string]string{"c.txt": "new"})
	f.move(f.head)
	_, err := db.GetEngine(ctx).ID(2).Cols("merge_base", "status").Update(&issues_model.PullRequest{MergeBase: f.master, Status: issues_model.PullRequestStatusMergeable})
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Where("issue_id = 3").Delete(new(issues_model.Review))
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Where("user_id = 4 AND repo_id = 1").Delete(new(access_model.Access))
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &access_model.Access{UserID: 4, RepoID: 1, Mode: perm_model.AccessModeWrite}))
	f.reviewer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	f.owner = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	return f
}

// move points the branch and the head ref of the change request at commit, as a finished push does.
func (f *x23a) move(commit string) { f.repo.Set(commit, branchOf2, pullRefOf2) }

func (f *x23a) pr() *issues_model.PullRequest {
	return unittest.AssertExistsAndLoadBean(f.t, &issues_model.PullRequest{ID: 2})
}

func (f *x23a) protect(pb *git_model.ProtectedBranch) *git_model.ProtectedBranch {
	pb.RepoID, pb.RuleName = 1, "master"
	require.NoError(f.t, db.Insert(f.t.Context(), pb))
	return pb
}

func (f *x23a) approve(commit string) *issues_model.Review {
	r := &issues_model.Review{Type: issues_model.ReviewTypeApprove, ReviewerID: 4, IssueID: 3, Official: true, CommitID: commit}
	require.NoError(f.t, db.Insert(f.t.Context(), r))
	return r
}

func (f *x23a) gate() error { return CheckPullBranchProtections(f.t.Context(), f.pr(), false) }

func (f *x23a) refused(msg string) {
	f.t.Helper()
	require.ErrorIs(f.t, f.gate(), ErrNotReadyToMerge, msg)
}

func (f *x23a) perm(user *user_model.User) *access_model.Permission {
	repo := unittest.AssertExistsAndLoadBean(f.t, &repo_model.Repository{ID: 1})
	p, err := access_model.GetDoerRepoPermission(f.t.Context(), repo, user)
	require.NoError(f.t, err)
	return &p
}

func TestApprovalCountsForHead(t *testing.T) {
	for name, pb := range map[string]*git_model.ProtectedBranch{
		"required count": {RequiredApprovals: 1},
		"approval rule":  {},
		"code owners":    {BlockOnCodeownerReviews: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newX23a(t)
			ctx := t.Context()
			switch name {
			case "approval rule":
				require.NoError(t, mergerule_model.InsertRule(ctx, &mergerule_model.Rule{RepoID: 1, Name: "a", RequiredApprovals: 1}, []int64{4}, nil))
			case "code owners":
				f.repo.Set(f.repo.Commit(f.master, map[string]string{"CODEOWNERS": "c\\.txt @user4\n"}), "refs/heads/master")
			}
			f.protect(pb)
			f.approve(f.head)
			require.NoError(t, f.gate(), "approval of the head")
			changed := f.repo.Commit(f.head, map[string]string{"c.txt": "changed"})
			f.move(changed)
			f.refused("content change without the push job")
			if name != "required count" {
				return
			}

			// a clean rebase keeps the change, so the hook of services/pull is set
			advanced := f.repo.Commit(f.master, map[string]string{"other.txt": "x"})
			f.repo.Set(advanced, "refs/heads/master")
			f.move(f.repo.Commit(advanced, map[string]string{"c.txt": "new"}))
			require.NoError(t, f.gate(), "clean rebase")
			f.repo.Set(f.master, "refs/heads/master")

			f.move(changed)
			registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: 1, Key: registry.KeyApprovalsKeepOnPush, Value: true}})
			require.NoError(t, f.gate(), "the project keeps approvals")
			pb.IgnoreStaleApprovals = true
			_, err := db.GetEngine(ctx).ID(pb.ID).Cols("ignore_stale_approvals").Update(pb)
			require.NoError(t, err)
			f.refused("stale approvals are ignored")
			registry.Replace(nil)

			issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 3})
			require.NoError(t, issue.LoadRepo(ctx))
			repo, closer, err := git.RepositoryFromContextOrOpen(ctx, issue.Repo)
			require.NoError(t, err)
			defer closer.Close()
			// an approval sent for another commit than the head: the old one, none, and a name that Git resolves to the head
			for _, commit := range []string{f.head, "", "tracking"} {
				_, err = db.GetEngine(ctx).Where("issue_id = 3").Delete(new(issues_model.Review))
				require.NoError(t, err)
				if commit == f.head {
					_, _, err = SubmitReview(ctx, f.reviewer, repo, issue, issues_model.ReviewTypeApprove, "ok", commit, nil)
					require.NoError(t, err)
				} else {
					f.approve(commit)
				}
				f.refused("commit " + commit)
			}
		})
	}
}

func TestMergeHead(t *testing.T) {
	f := newX23a(t)
	ctx := t.Context()
	master := f.repo.ID("refs/heads/master")
	f.protect(&git_model.ProtectedBranch{RequiredApprovals: 1, EnableMergeWhitelist: false})
	r := f.approve(f.head)
	next := f.repo.Commit(f.head, map[string]string{"c.txt": "changed"})
	f.repo.Set(next, branchOf2) // the branch moved, the head ref did not

	// a reader may not merge: nothing is written
	require.NoError(t, pull_model.ScheduleAutoMerge(ctx, f.owner, 2, repo_model.MergeStyleMerge, "", false))
	reader := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	head, err := MergeHead(ctx, reader, f.perm(reader), f.pr())
	require.NoError(t, err)
	assert.Empty(t, head)
	assert.Equal(t, f.head, f.repo.ID(pullRefOf2))
	assert.False(t, unittest.AssertExistsAndLoadBean(t, &issues_model.Review{ID: r.ID}).Dismissed)
	unittest.AssertExistsAndLoadBean(t, &pull_model.AutoMerge{PullID: 2})

	_, err = MergeHead(ctx, f.owner, f.perm(f.owner), f.pr())
	assert.True(t, IsErrSHADoesNotMatch(err), "%v", err)
	assert.Equal(t, next, f.repo.ID(pullRefOf2))
	assert.True(t, unittest.AssertExistsAndLoadBean(t, &issues_model.Review{ID: r.ID}).Dismissed)
	unittest.AssertNotExistsBean(t, &pull_model.AutoMerge{PullID: 2})
	head, err = MergeHead(ctx, f.owner, f.perm(f.owner), f.pr())
	require.NoError(t, err)
	assert.Equal(t, next, head)

	for name, c := range map[string]struct{ head, named string }{
		"named is not judged": {next, f.head},
		"judged is not tip":   {f.head, ""},
		"nothing judged":      {"", ""},
	} {
		err = MergeJudged(ctx, 2, f.owner, repo_model.MergeStyleMerge, c.head, c.named, "m")
		assert.True(t, IsErrSHADoesNotMatch(err), "%s: %v", name, err)
		assert.Equal(t, master, f.repo.ID("refs/heads/master"), name)
	}

	f.repo.Set(f.head, branchOf2)
	for name, change := range map[string]func(*issues_model.PullRequest){
		"agit":   func(pr *issues_model.PullRequest) { pr.Flow = issues_model.PullRequestFlowAGit },
		"closed": func(pr *issues_model.PullRequest) { pr.Issue.IsClosed = true },
	} {
		pr := f.pr()
		require.NoError(t, pr.LoadIssue(ctx))
		change(pr)
		moved, err := SyncHead(ctx, f.owner, pr)
		require.NoError(t, err, name)
		assert.False(t, moved, name)
		assert.Equal(t, next, f.repo.ID(pullRefOf2), name)
	}
}

func TestRetargetRemovesApprovals(t *testing.T) {
	for _, name := range []string{"as written", "dev forced back", "dev deleted", "approvals kept"} {
		t.Run(name, func(t *testing.T) {
			f := newX23a(t)
			ctx := t.Context()
			unreviewed := f.repo.Commit(f.master, map[string]string{"x.txt": "unreviewed"})
			f.repo.Set(unreviewed, "refs/heads/dev")
			require.NoError(t, db.Insert(ctx, &git_model.Branch{RepoID: 1, Name: "dev", CommitID: unreviewed, PusherID: 2}))
			f.move(f.repo.Commit(unreviewed, map[string]string{"c.txt": "harmless"}))
			setBase := func(commit string) {
				_, err := db.GetEngine(ctx).ID(2).Cols("base_branch", "merge_base").Update(&issues_model.PullRequest{BaseBranch: "dev", MergeBase: commit})
				require.NoError(t, err)
			}
			setBase(unreviewed)
			f.protect(&git_model.ProtectedBranch{RequiredApprovals: 1})
			r := f.approve(f.repo.ID(pullRefOf2))
			switch name {
			case "dev forced back":
				f.repo.Set(f.master, "refs/heads/dev")
				setBase(f.master)
			case "dev deleted":
				f.repo.Delete("refs/heads/dev")
				_, err := db.GetEngine(ctx).Where("repo_id = 1 AND name = ?", "dev").Cols("is_deleted").Update(&git_model.Branch{IsDeleted: true})
				require.NoError(t, err)
				setBase(f.master)
			case "approvals kept":
				registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: 1, Key: registry.KeyApprovalsKeepOnPush, Value: true}})
			}
			if name == "dev deleted" {
				require.NoError(t, retargetBranchPulls(ctx, f.owner, 1, "dev", "master"))
			} else {
				pr := f.pr()
				require.NoError(t, pr.LoadIssue(ctx))
				require.NoError(t, pr.Issue.LoadRepo(ctx))
				require.NoError(t, ChangeTargetBranch(ctx, pr, f.owner, "master"))
			}
			assert.Equal(t, "master", f.pr().BaseBranch)
			r = unittest.AssertExistsAndLoadBean(t, &issues_model.Review{ID: r.ID})
			if name == "approvals kept" {
				assert.False(t, r.Dismissed)
				assert.True(t, r.Stale)
				return
			}
			assert.True(t, r.Dismissed)
			f.refused("after the change of target")
		})
	}
}

func TestDependenciesSwitch(t *testing.T) {
	pr, check := cr04bChange(t)
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &issues_model.IssueDependency{UserID: 2, IssueID: pr.IssueID, DependencyID: 1}))
	enable := func(on bool) {
		_, err := db.GetEngine(ctx).Where("repo_id = 1 AND type = ?", unit.TypeIssues).Cols("config").
			Update(&repo_model.RepoUnit{Config: &repo_model.IssuesConfig{EnableDependencies: on}})
		require.NoError(t, err)
		pr.BaseRepo.Units = nil
	}
	enable(true)
	require.ErrorIs(t, check(MergeCheckTypeGeneral, false), ErrDependenciesLeft)
	enable(false)
	require.NoError(t, check(MergeCheckTypeGeneral, false))
}
