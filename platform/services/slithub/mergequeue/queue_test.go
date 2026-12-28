// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergequeue

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	mergequeue_model "gitea.dev/models/slithub/mergequeue"
	repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/models/webhook"
	"gitea.dev/modules/commitstatus"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	pull_service "gitea.dev/services/pull"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

// fixture is user2/repo1 (owned and administered by user2) with a queue on master.
type fixture struct {
	t       *testing.T
	ctx     context.Context
	repo    *repo_model.Repository
	gitRepo *git.Repository
	doer    *user_model.User
	foreign []bool // the foreign flag of every queue event
}

func setup(t *testing.T) *fixture {
	unittest.PrepareTestEnv(t)
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	f := &fixture{t: t, ctx: t.Context()}
	f.repo = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	f.doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	var err error
	f.gitRepo, err = git.OpenRepository(f.ctx, f.repo)
	require.NoError(t, err)
	t.Cleanup(func() { f.gitRepo.Close() })
	// no delivery worker runs in a unit test
	_, err = db.GetEngine(f.ctx).Where("1 = 1").Delete(new(webhook.Webhook))
	require.NoError(t, err)

	oldMerge, oldNotify, oldPush, oldCheck := mergeFn, notifyMergeQueue, pushQueue, pull_service.AddPullRequestToCheckQueue
	t.Cleanup(func() {
		mergeFn, notifyMergeQueue, pushQueue, pull_service.AddPullRequestToCheckQueue, afterMergeHook = oldMerge, oldNotify, oldPush, oldCheck, nil
	})
	mergeFn = f.merge
	notifyMergeQueue = func(_ context.Context, _ *repo_model.Repository, _ *user_model.User, _ string, foreign bool, _ *api.SlithubMergeQueuePayload) {
		f.foreign = append(f.foreign, foreign)
	}
	pushQueue = func(string) {}
	pull_service.AddPullRequestToCheckQueue = func(int64) {}
	armed.Clear() // a timer of an earlier test

	_, err = EnableBranch(f.ctx, f.doer, f.repo, "master")
	require.NoError(t, err)
	return f
}

func (f *fixture) head(ref string) string {
	sha, err := git.GetFullCommitID(f.ctx, f.repo, ref)
	require.NoError(f.t, err)
	return sha
}

// commit adds a top-level path to the tree of parent and returns the new commit.
func (f *fixture) commit(parent, path, content string) string {
	out := func(cmd *gitcmd.Command) string {
		stdout, _, err := cmd.WithRepo(f.repo).RunStdString(f.ctx)
		require.NoError(f.t, err)
		return stdout
	}
	blob := strings.TrimSpace(out(gitcmd.NewCommand("hash-object", "-w", "--stdin").WithStdinBytes([]byte(content))))
	var list strings.Builder
	for _, line := range strings.SplitAfter(out(gitcmd.NewCommand("ls-tree").AddDynamicArguments(parent)), "\n") {
		if !strings.HasSuffix(line, "\t"+path+"\n") {
			list.WriteString(line)
		}
	}
	list.WriteString("100644 blob " + blob + "\t" + path + "\n")
	treeID := strings.TrimSpace(out(gitcmd.NewCommand("mktree").WithStdinBytes([]byte(list.String()))))
	tree, err := f.gitRepo.GetTree(f.ctx, treeID)
	require.NoError(f.t, err)
	sig := f.doer.NewGitSig()
	sha, err := f.gitRepo.CommitTree(f.ctx, sig, sig, tree, git.CommitTreeOpts{Parents: []string{parent}, Message: "add " + path, NoGPGSign: true})
	require.NoError(f.t, err)
	return sha.String()
}

func (f *fixture) ref(name, sha string) {
	require.NoError(f.t, git.UpdateRef(f.ctx, f.repo, name, sha))
}

// request opens a change request into master whose head adds path.
func (f *fixture) request(index int64, path string) *issues_model.PullRequest {
	sha := f.commit(f.head("refs/heads/master"), path, path+"\n")
	branch := fmt.Sprintf("q%d", index)
	f.ref("refs/heads/"+branch, sha)
	f.ref(git.RefNameFromPullIndex(index).String(), sha)
	issue := &issues_model.Issue{RepoID: 1, Index: index, PosterID: 2, Title: "q " + path, IsPull: true}
	require.NoError(f.t, db.Insert(f.ctx, issue))
	pr := &issues_model.PullRequest{
		IssueID: issue.ID, Index: index, HeadRepoID: 1, BaseRepoID: 1, HeadBranch: branch, BaseBranch: "master",
		Status: issues_model.PullRequestStatusMergeable,
	}
	require.NoError(f.t, db.Insert(f.ctx, pr))
	return pr
}

func (f *fixture) perm() access_model.Permission {
	perm, err := access_model.GetIndividualUserRepoPermission(f.ctx, f.repo, f.doer)
	require.NoError(f.t, err)
	return perm
}

func (f *fixture) add(pr *issues_model.PullRequest) {
	_, err := Add(f.ctx, f.doer, f.perm(), pr, nil)
	require.NoError(f.t, err)
}

func (f *fixture) entry(pr *issues_model.PullRequest) *mergequeue_model.Entry {
	e, err := mergequeue_model.LatestEntryByPull(f.ctx, pr.ID)
	require.NoError(f.t, err)
	require.NotNil(f.t, e)
	return e
}

func (f *fixture) status(pr *issues_model.PullRequest, state commitstatus.CommitStatusState) {
	sha, err := git.NewIDFromString(f.entry(pr).QueueCommitID)
	require.NoError(f.t, err)
	require.NoError(f.t, git_model.NewCommitStatus(f.ctx, git_model.NewCommitStatusOptions{
		Repo: f.repo, Creator: f.doer, SHA: sha,
		CommitStatus: &git_model.CommitStatus{State: state, Context: "ci/test"},
	}))
}

// merge stands in for pull_service.Merge, whose push needs a running server.
func (f *fixture) merge(ctx context.Context, pullID int64, _ *user_model.User, _ repo_model.MergeStyle, head, message string, _ bool) error {
	target := f.head("refs/heads/master")
	base, err := git.MergeBase(ctx, f.repo, target, head)
	require.NoError(f.t, err)
	tree, conflict, _, err := git.MergeTree(ctx, f.repo, target, head, base)
	require.NoError(f.t, err)
	require.False(f.t, conflict)
	treeObj, err := f.gitRepo.GetTree(ctx, tree)
	require.NoError(f.t, err)
	sig := f.doer.NewGitSig()
	sha, err := f.gitRepo.CommitTree(ctx, sig, sig, treeObj, git.CommitTreeOpts{Parents: []string{target, head}, Message: message, NoGPGSign: true})
	require.NoError(f.t, err)
	f.ref("refs/heads/master", sha.String())
	_, err = db.GetEngine(ctx).ID(pullID).Cols("has_merged").Update(&issues_model.PullRequest{HasMerged: true})
	return err
}

func (f *fixture) process() bool {
	wait, err := Process(1, "master")
	require.NoError(f.t, err)
	return wait
}

func (f *fixture) setPR(pr *issues_model.PullRequest, cols string, value *issues_model.PullRequest) {
	_, err := db.GetEngine(f.ctx).ID(pr.ID).Cols(cols).Update(value)
	require.NoError(f.t, err)
}

func (f *fixture) has(ref, path string) bool {
	commit, err := f.gitRepo.GetCommit(f.ctx, ref)
	require.NoError(f.t, err)
	_, err = commit.Tree().GetBlobByPath(f.ctx, f.gitRepo, path)
	return err == nil
}

func TestProcessBuildAndOrder(t *testing.T) {
	f := setup(t)
	p1, p2 := f.request(101, "one.txt"), f.request(102, "two.txt")
	f.add(p1)
	f.add(p2)
	e1, e2 := f.entry(p1), f.entry(p2)
	assert.True(t, f.has(e2.QueueCommitID, "one.txt") && f.has(e2.QueueCommitID, "two.txt"))
	assert.False(t, f.has(e1.QueueCommitID, "two.txt"))

	// (b) a green entry behind waits
	f.status(p2, commitstatus.CommitStatusSuccess)
	assert.False(t, f.process())
	assert.Equal(t, mergequeue_model.StateQueued, f.entry(p2).State)
	assert.True(t, f.entry(p1).IsLive())

	// (c) both green merge in order, the second without a rebuild
	f.status(p1, commitstatus.CommitStatusSuccess)
	assert.False(t, f.process())
	assert.Equal(t, mergequeue_model.StateMerged, f.entry(p1).State)
	assert.Equal(t, mergequeue_model.StateMerged, f.entry(p2).State)
	assert.Equal(t, e2.QueueCommitID, f.entry(p2).QueueCommitID)
	_, err := f.gitRepo.GetRefCommitID(f.ctx, "refs/heads/"+e1.QueueBranch)
	assert.Error(t, err, "the queue branch is temporary")
}

func TestProcessWaitsWhileChecking(t *testing.T) {
	f := setup(t)
	p1, p2 := f.request(101, "one.txt"), f.request(102, "two.txt")
	f.add(p1)
	f.add(p2)
	f.status(p1, commitstatus.CommitStatusSuccess)
	f.status(p2, commitstatus.CommitStatusSuccess)

	// (a)
	f.setPR(p1, "status", &issues_model.PullRequest{Status: issues_model.PullRequestStatusChecking})
	assert.True(t, f.process())
	assert.Equal(t, mergequeue_model.StateQueued, f.entry(p1).State)

	// (g) a wait arms a timer only while the platform runs
	oldShutdown := shutdownCtx
	defer func() { shutdownCtx = oldShutdown }()
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	shutdownCtx = func() context.Context { return ended }
	before := armedTimers.Load()
	run(1, "master")
	assert.Equal(t, before, armedTimers.Load())
	shutdownCtx = func() context.Context { return t.Context() }
	run(1, "master")
	assert.Equal(t, before+1, armedTimers.Load())
	run(1, "master")
	assert.Equal(t, before+1, armedTimers.Load(), "one retry chain per queue")

	// (f) the entry behind is read when the walk reaches it
	f.setPR(p1, "status", &issues_model.PullRequest{Status: issues_model.PullRequestStatusMergeable})
	afterMergeHook = func() {
		f.setPR(p2, "status", &issues_model.PullRequest{Status: issues_model.PullRequestStatusChecking})
		afterMergeHook = nil
	}
	assert.True(t, f.process())
	assert.Equal(t, mergequeue_model.StateMerged, f.entry(p1).State)
	assert.Equal(t, mergequeue_model.StateQueued, f.entry(p2).State)
}

func TestProcessDrops(t *testing.T) {
	f := setup(t)
	p1, p2, p3 := f.request(101, "clash.txt"), f.request(102, "two.txt"), f.request(103, "three.txt")
	f.add(p1)
	f.add(p2)
	f.add(p3)
	old := f.entry(p2).QueueCommitID

	// a failed head is dropped and those behind are rebuilt without it
	f.status(p1, commitstatus.CommitStatusFailure)
	f.process()
	assert.Equal(t, mergequeue_model.StateDropped, f.entry(p1).State)
	assert.Equal(t, "failed checks on the queue branch: ci/test", f.entry(p1).Reason)
	assert.NotEqual(t, old, f.entry(p2).QueueCommitID)
	assert.False(t, f.has(f.entry(p2).QueueCommitID, "clash.txt"))
	assert.Equal(t, 1, f.entry(p2).Position)

	// a conflict with the target drops
	f.ref("refs/heads/master", f.commit(f.head("refs/heads/master"), "two.txt", "other\n"))
	f.process()
	assert.Equal(t, mergequeue_model.StateDropped, f.entry(p2).State)
	assert.Contains(t, f.entry(p2).Reason, "two.txt")

	// (h) a moved head removes, and nothing is merged
	f.status(p3, commitstatus.CommitStatusSuccess)
	f.ref(git.RefNameFromPullIndex(103).String(), f.head("refs/heads/master"))
	f.process()
	assert.Equal(t, mergequeue_model.StateRemoved, f.entry(p3).State)
	assert.Equal(t, "the source branch changed", f.entry(p3).Reason)
}

func TestProcessRemoves(t *testing.T) {
	f := setup(t)
	p1 := f.request(101, "one.txt")
	f.add(p1)
	_, err := db.GetEngine(f.ctx).ID(p1.IssueID).Cols("name").Update(&issues_model.Issue{Title: "WIP: q"})
	require.NoError(t, err)
	f.process()
	assert.Equal(t, "the change request was marked as work in progress", f.entry(p1).Reason)

	// (n) the adder can no longer sign in
	for i, u := range []*user_model.User{{ProhibitLogin: true}, {IsActive: false}} {
		p := f.request(int64(102+i), fmt.Sprintf("%d.txt", i))
		f.add(p)
		col := []string{"prohibit_login", "is_active"}[i]
		_, err := db.GetEngine(f.ctx).ID(f.doer.ID).Cols(col).Update(u)
		require.NoError(t, err)
		f.process()
		assert.Equal(t, "the user who added it can no longer sign in", f.entry(p).Reason, col)
		_, err = db.GetEngine(f.ctx).ID(f.doer.ID).Cols("prohibit_login", "is_active").Update(&user_model.User{IsActive: true})
		require.NoError(t, err)
	}

	// a deleted adder removes
	p := f.request(110, "gone.txt")
	f.add(p)
	e := f.entry(p)
	_, err = db.GetEngine(f.ctx).ID(e.ID).Cols("doer_id").Update(&mergequeue_model.Entry{DoerID: 999999})
	require.NoError(t, err)
	f.process()
	assert.Equal(t, "the user who added it no longer exists", f.entry(p).Reason)
}

func TestProcessRefusalOfCheckPullMergeable(t *testing.T) {
	f := setup(t)
	p1 := f.request(101, "one.txt")
	f.add(p1)
	// an open dependency is refused only by CheckPullMergeable, where the repository has dependencies on (BR-CR-02-001)
	_, err := db.GetEngine(f.ctx).Where("repo_id = ? AND type = ?", p1.BaseRepoID, unit.TypeIssues).Cols("config").
		Update(&repo_model.RepoUnit{Config: &repo_model.IssuesConfig{EnableDependencies: true}})
	require.NoError(t, err)
	require.NoError(t, db.Insert(f.ctx, &issues_model.IssueDependency{UserID: 2, IssueID: p1.IssueID, DependencyID: 1}))
	f.status(p1, commitstatus.CommitStatusSuccess)
	f.process()
	assert.Equal(t, mergequeue_model.StateDropped, f.entry(p1).State)
	assert.Contains(t, f.entry(p1).Reason, "the merge was refused: ")
}

func TestProcessMergingAndErrors(t *testing.T) {
	f := setup(t)
	p1 := f.request(101, "one.txt")
	f.add(p1)
	e := f.entry(p1)

	// (d) a skip write does not touch the queue's own merge
	_, err := db.GetEngine(f.ctx).ID(e.ID).Cols("state").Update(&mergequeue_model.Entry{State: mergequeue_model.StateMerging})
	require.NoError(t, err)
	changed, err := mergequeue_model.EndSkipped(f.ctx, e.ID, "x")
	require.NoError(t, err)
	assert.False(t, changed)

	// (j) a left-over merging entry is resolved by the next round
	f.process()
	assert.Equal(t, mergequeue_model.StateQueued, f.entry(p1).State)
	// and by Init
	_, err = db.GetEngine(f.ctx).ID(e.ID).Cols("state").Update(&mergequeue_model.Entry{State: mergequeue_model.StateMerging})
	require.NoError(t, err)
	require.NoError(t, resume(f.ctx))
	assert.Equal(t, mergequeue_model.StateQueued, f.entry(p1).State)

	// (m) an archived repository changes nothing
	f.status(p1, commitstatus.CommitStatusSuccess)
	_, err = db.GetEngine(f.ctx).ID(1).Cols("is_archived").Update(&repo_model.Repository{IsArchived: true})
	require.NoError(t, err)
	f.process()
	assert.Equal(t, mergequeue_model.StateQueued, f.entry(p1).State)
	_, err = db.GetEngine(f.ctx).ID(1).Cols("is_archived").Update(&repo_model.Repository{})
	require.NoError(t, err)

	// a repository pending deletion changes nothing
	require.NoError(t, db.Insert(f.ctx, &repodeletion_model.RepoDeletion{RepoID: 1}))
	f.process()
	assert.Equal(t, mergequeue_model.StateQueued, f.entry(p1).State)
	require.NoError(t, repodeletion_model.Delete(f.ctx, 1))

	// (l) the target moved during the merge
	mergeFn = func(context.Context, int64, *user_model.User, repo_model.MergeStyle, string, string, bool) error {
		return &git.ErrPushOutOfDate{}
	}
	assert.True(t, f.process())
	assert.Equal(t, mergequeue_model.StateQueued, f.entry(p1).State)

	// (k) the caller's context does not stop a merge
	mergeFn = f.merge
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.Error(t, ctx.Err())
	f.process()
	assert.Equal(t, mergequeue_model.StateMerged, f.entry(p1).State)
}

func TestSkipMergeRebuilds(t *testing.T) {
	f := setup(t)
	p1, p2 := f.request(101, "one.txt"), f.request(102, "two.txt")
	f.add(p1)
	f.add(p2)
	before := f.entry(p2).QueueCommitID
	require.NoError(t, f.merge(f.ctx, p1.ID, f.doer, repo_model.MergeStyleMerge, f.entry(p1).HeadCommitID, "skip", false))
	p1.HasMerged = true
	(&notifier{}).MergePullRequest(f.ctx, f.doer, p1)
	assert.Equal(t, mergequeue_model.StateRemoved, f.entry(p1).State)
	assert.Empty(t, f.entry(p2).BaseTreeID)
	unittest.AssertExistsAndLoadBean(t, &audit_model.Event{Action: ActionSkip})
	f.process()
	assert.NotEqual(t, before, f.entry(p2).QueueCommitID)
}

func TestForeign(t *testing.T) {
	for name, c := range map[string]struct {
		cols string
		pr   issues_model.PullRequest
	}{
		"agit": {"flow", issues_model.PullRequest{Flow: issues_model.PullRequestFlowAGit}},
		"fork": {"head_repo_id", issues_model.PullRequest{HeadRepoID: 2}},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			p1, p2 := f.request(101, "one.txt"), f.request(102, "two.txt")
			f.setPR(p1, c.cols, &c.pr)
			f.add(p1)
			f.add(p2)
			assert.Equal(t, []bool{true, true}, f.foreign)
			f.foreign = nil
			require.NoError(t, Remove(f.ctx, f.doer, f.perm(), p1))
			assert.Equal(t, []bool{false}, f.foreign)
		})
	}
}

func TestSkipMergeSeenByProcess(t *testing.T) {
	f := setup(t)
	p1, p2 := f.request(101, "one.txt"), f.request(102, "two.txt")
	f.add(p1)
	f.add(p2)
	before := f.entry(p2).QueueCommitID
	// the merge is committed, the notifier has not run yet
	require.NoError(t, f.merge(f.ctx, p1.ID, f.doer, repo_model.MergeStyleMerge, f.entry(p1).HeadCommitID, "skip", false))
	f.process()
	(&notifier{}).MergePullRequest(f.ctx, f.doer, p1)
	assert.Equal(t, mergequeue_model.StateRemoved, f.entry(p1).State)
	assert.Equal(t, "merged past the merge queue", f.entry(p1).Reason)
	assert.Equal(t, 1, unittest.GetCount(t, &audit_model.Event{Action: ActionSkip}))
	assert.Empty(t, f.entry(p2).BaseTreeID)
	f.process()
	assert.NotEqual(t, before, f.entry(p2).QueueCommitID)
}

func TestRemoveNeedsItsAuditEvent(t *testing.T) {
	f := setup(t)
	p1 := f.request(101, "one.txt")
	f.add(p1)
	rename := func(from, to string) {
		_, err := db.GetEngine(f.ctx).Exec("ALTER TABLE " + from + " RENAME TO " + to)
		require.NoError(t, err)
	}
	rename("audit_event", "audit_event_away")
	err := Remove(f.ctx, f.doer, f.perm(), p1)
	rename("audit_event_away", "audit_event")
	require.Error(t, err)
	assert.True(t, f.entry(p1).IsLive(), "no removal without its audit event")

	require.NoError(t, Remove(f.ctx, f.doer, f.perm(), p1))
	assert.Equal(t, "removed by a user", f.entry(p1).Reason)
	assert.Equal(t, 1, unittest.GetCount(t, &audit_model.Event{Action: ActionRemove}))
}

func TestResumeGoesOnAfterAnError(t *testing.T) {
	f := setup(t)
	p1 := f.request(101, "one.txt")
	f.add(p1)
	e := f.entry(p1)
	_, err := db.GetEngine(f.ctx).ID(e.ID).Cols("state").Update(&mergequeue_model.Entry{State: mergequeue_model.StateMerging})
	require.NoError(t, err)
	f.setPR(p1, "has_merged", &issues_model.PullRequest{HasMerged: true})
	// a lock left by a hard stop: the queue ref cannot be removed
	lock := filepath.Join(setting.RepoRootPath, "user2", "repo1.git", "refs", "heads", filepath.FromSlash(e.QueueBranch)+".lock")
	require.NoError(t, os.WriteFile(lock, nil, 0o600))
	var pushed []string
	pushQueue = func(key string) { pushed = append(pushed, key) }
	require.NoError(t, resume(f.ctx))
	assert.Equal(t, []string{"1/master"}, pushed)
	assert.Equal(t, mergequeue_model.StateMerging, f.entry(p1).State, "the removal did fail")
}

func TestAddAndDisableBranch(t *testing.T) {
	f := setup(t)
	p1 := f.request(101, "one.txt")
	_, err := Add(f.ctx, user_model.NewActionsUser(), f.perm(), p1, nil)
	var refusal *Refusal
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, 403, refusal.Status)
	_, err = Add(f.ctx, f.doer, f.perm(), p1, []string{"status_checks", "approvals"})
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, "Merge requirements other than status checks are not met: approvals", refusal.Message)
	f.add(p1)

	for name, want := range map[string]string{
		"slithub-queue":          "A merge queue cannot be enabled on \"slithub-queue\"",
		strings.Repeat("a", 201): "A merge queue cannot be enabled on \"" + strings.Repeat("a", 201) + "\"",
		"q101":                   "Delete the branches named slithub-queue first",
	} {
		require.NoError(t, db.Insert(f.ctx, &git_model.Branch{RepoID: 1, Name: name, CommitID: "0"}))
		if name == "q101" {
			f.ref("refs/heads/slithub-queue/old", f.head("refs/heads/master"))
		}
		_, err := EnableBranch(f.ctx, f.doer, f.repo, name)
		require.ErrorAs(t, err, &refusal, name)
		assert.Equal(t, want, refusal.Message)
	}

	other := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})
	rows, err := mergequeue_model.Branches(f.ctx, 1)
	require.NoError(t, err)
	// the owner of repository 2 cannot disable repository 1's queue through it
	require.ErrorIs(t, DisableBranch(f.ctx, f.doer, other, rows[0].ID), util.ErrNotExist)
	assert.Equal(t, mergequeue_model.StateQueued, f.entry(p1).State)
	f.head("refs/heads/" + f.entry(p1).QueueBranch)

	writer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	require.ErrorAs(t, DisableBranch(f.ctx, writer, f.repo, rows[0].ID), &refusal)
	assert.Equal(t, 403, refusal.Status)
	unittest.AssertNotExistsBean(t, &audit_model.Event{Action: ActionDisable})

	require.NoError(t, DisableBranch(f.ctx, f.doer, f.repo, rows[0].ID))
	assert.Equal(t, "the merge queue was disabled", f.entry(p1).Reason)
	unittest.AssertNotExistsBean(t, &mergequeue_model.Branch{RepoID: 1})
}

func TestCheckDirectMerge(t *testing.T) {
	f := setup(t)
	writer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	queued, plain := f.request(101, "one.txt"), f.request(102, "two.txt")
	f.add(queued)
	check := func(doer *user_model.User, pr *issues_model.PullRequest, auto, force bool) (int, string) {
		return CheckDirectMerge(f.ctx, doer, access_model.Permission{}, pr, auto, force)
	}
	expect := func(name string, doer *user_model.User, pr *issues_model.PullRequest, auto, force bool, message string) {
		_, got := check(doer, pr, auto, force)
		assert.Equal(t, message, got, name)
	}
	hidden := func(doer *user_model.User, pr *issues_model.PullRequest) bool {
		require.NoError(t, pr.LoadIssue(f.ctx))
		box := Box(f.ctx, doer, f.perm(), pr.Issue, true)
		require.NotNil(t, box)
		return box.HideMergeForm
	}
	expect("not queued plain", writer, plain, false, false, "")
	expect("not queued forced", writer, plain, false, true, "")
	expect("auto on a queue branch", f.doer, plain, true, false, refuseAutoQueue)
	expect("queued plain", f.doer, queued, false, false, refuseQueued)
	expect("no rule, admin force", f.doer, queued, false, true, "")
	expect("no rule, writer force", writer, queued, false, true, refuseSkip)
	assert.False(t, hidden(f.doer, queued))
	assert.True(t, hidden(writer, queued))
	assert.False(t, hidden(writer, plain))

	rule := &git_model.ProtectedBranch{RepoID: 1, RuleName: "master"}
	require.NoError(t, db.Insert(f.ctx, rule))
	expect("rule, admin force", f.doer, queued, false, true, "")
	set := func(cols ...string) {
		_, err := db.GetEngine(f.ctx).ID(rule.ID).Cols(cols...).Update(rule)
		require.NoError(t, err)
	}
	rule.BlockAdminMergeOverride = true
	set("block_admin_merge_override")
	expect("admin override blocked", f.doer, queued, false, true, refuseSkip)
	assert.True(t, hidden(f.doer, queued))
	rule.EnableBypassAllowlist, rule.BypassAllowlistUserIDs = true, []int64{writer.ID}
	set("enable_bypass_allowlist", "bypass_allowlist_user_i_ds")
	expect("writer on the bypass list", writer, queued, false, true, "")
	assert.False(t, hidden(writer, queued))
}
