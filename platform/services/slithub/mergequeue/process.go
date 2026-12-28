// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergequeue

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	issues_model "gitea.dev/models/issues"
	perm_model "gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	mergequeue_model "gitea.dev/models/slithub/mergequeue"
	repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/graceful"
	"gitea.dev/modules/log"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	webhook_module "gitea.dev/modules/webhook"
	actions_service "gitea.dev/services/actions"
	asymkey_service "gitea.dev/services/asymkey"
	"gitea.dev/services/convert"
	pull_service "gitea.dev/services/pull"
	repo_service "gitea.dev/services/repository"
	webhook_service "gitea.dev/services/webhook"
)

// Calls a test observes or replaces.
var (
	mergeFn          = pull_service.Merge
	notifyMergeQueue = actions_service.NotifyMergeQueue
	shutdownCtx      = func() context.Context { return graceful.GetManager().ShutdownContext() }
	afterMergeHook   func() // nil outside tests
	armedTimers      atomic.Int64
	armed            sync.Map // key: a retry timer is running
	waitLogged       sync.Map // entry ID: the wait was logged
)

const (
	checkingRetry = 2 * time.Second
	errorRetry    = time.Minute
)

func branchKey(repoID int64, branch string) string {
	return strconv.FormatInt(repoID, 10) + "/" + branch
}

// run processes a queue and schedules another round when it has to wait or failed.
func run(repoID int64, branch string) {
	wait, err := Process(repoID, branch)
	switch {
	case err != nil:
		log.Error("merge queue of repository %d, branch %s: %v", repoID, branch, err)
		retry(branchKey(repoID, branch), errorRetry)
	case wait:
		retry(branchKey(repoID, branch), checkingRetry)
	}
}

// retry pushes key later, unless the platform is shutting down (Init resumes at the next start).
func retry(key string, after time.Duration) {
	if shutdownCtx().Err() != nil {
		return
	}
	if _, running := armed.LoadOrStore(key, true); running {
		return // one retry chain per queue
	}
	armedTimers.Add(1)
	time.AfterFunc(after, func() {
		armed.Delete(key)
		if shutdownCtx().Err() == nil {
			pushQueue(key)
		}
	})
}

// walk is one pass over a queue.
type walk struct {
	repo     *repo_model.Repository
	gitRepo  *git.Repository
	branch   string
	prev     string // the commit the next entry is built on
	prevTree string
	head     bool // no live entry is ahead
	foreign  bool // a live entry ahead holds fork or AGit content
	wait     bool
}

func (w *walk) setPrev(ctx context.Context, sha string) error {
	commit, err := w.gitRepo.GetCommit(ctx, sha)
	if err != nil {
		return err
	}
	w.prev, w.prevTree = commit.ID.String(), commit.TreeID.String()
	return nil
}

func (w *walk) toTarget(ctx context.Context) error {
	sha, err := git.GetFullCommitID(ctx, w.repo, git.BranchPrefix+w.branch)
	if err != nil {
		return err
	}
	return w.setPrev(ctx, sha)
}

// Process walks the queue of a branch in order: removes what left, builds what is stale and merges the head entry
// when its checks pass. wait is true when the head must be tried again soon. It runs on the hammer context, so a
// caller who goes away does not stop a merge halfway.
func Process(repoID int64, branch string) (wait bool, err error) {
	ctx := graceful.GetManager().HammerContext()
	release, err := lockBranch(ctx, repoID, branch)
	if err != nil {
		return false, err
	}
	defer release()

	repo, err := repo_model.GetRepositoryByID(ctx, repoID)
	if err != nil {
		if repo_model.IsErrRepoNotExist(err) {
			return false, nil
		}
		return false, err
	}
	pending, err := repodeletion_model.IsPending(ctx, repoID)
	if err != nil || pending || repo.IsArchived || !repo.UnitEnabled(ctx, unit.TypePullRequests) {
		return false, err
	}
	if err := repo.LoadOwner(ctx); err != nil {
		return false, err
	}
	entries, err := mergequeue_model.LiveEntries(ctx, repoID, branch)
	if err != nil || len(entries) == 0 {
		return false, err
	}
	// the lock proves that no queue merge of this branch is running
	for _, e := range entries {
		if e.State == mergequeue_model.StateMerging {
			if err := resolveMerging(ctx, repo, e); err != nil {
				return false, err
			}
		}
	}
	if entries, err = mergequeue_model.LiveEntries(ctx, repoID, branch); err != nil {
		return false, err
	}

	gitRepo, err := git.OpenRepository(ctx, repo)
	if err != nil {
		return false, err
	}
	defer gitRepo.Close()
	w := &walk{repo: repo, gitRepo: gitRepo, branch: branch, head: true}
	if err = w.toTarget(ctx); err == nil {
		for _, e := range entries {
			var stop bool
			if stop, err = w.entry(ctx, e); stop || err != nil {
				break
			}
		}
	}
	if rerr := renumber(ctx, repoID, branch); err == nil {
		err = rerr
	}
	return w.wait, err
}

func renumber(ctx context.Context, repoID int64, branch string) error {
	entries, err := mergequeue_model.LiveEntries(ctx, repoID, branch)
	if err != nil {
		return err
	}
	for i, e := range entries {
		if e.Position != i+1 {
			e.Position = i + 1
			if _, err := mergequeue_model.UpdateLive(ctx, e, "position"); err != nil {
				return err
			}
		}
	}
	return nil
}

func resolveMerging(ctx context.Context, repo *repo_model.Repository, e *mergequeue_model.Entry) error {
	pr, err := issues_model.GetPullRequestByID(ctx, e.PullID)
	if err != nil && !issues_model.IsErrPullRequestNotExist(err) {
		return err
	}
	if err == nil && pr.HasMerged {
		return end(ctx, repo, e, mergequeue_model.StateMerged, "")
	}
	e.State = mergequeue_model.StateQueued
	_, err = mergequeue_model.UpdateLive(ctx, e, "state")
	return err
}

// removeQueueBranch deletes the queue ref and its branch row, leaving no deleted-branch record.
func removeQueueBranch(ctx context.Context, repo *repo_model.Repository, name string) error {
	if name == "" {
		return nil
	}
	if err := git.RemoveRef(ctx, repo, git.BranchPrefix+name); err != nil {
		return err
	}
	return mergequeue_model.PurgeBranchRow(ctx, repo.ID, name)
}

// end removes the queue branch first, so a new add finds the name free, then records the outcome.
func end(ctx context.Context, repo *repo_model.Repository, e *mergequeue_model.Entry, state, reason string) error {
	if err := ctx.Err(); err != nil {
		return err // Init resolves the entry at the next start
	}
	if err := removeQueueBranch(ctx, repo, e.QueueBranch); err != nil {
		return err
	}
	waitLogged.Delete(e.ID)
	e.State, e.Reason, e.Position = state, reason, 0
	_, err := mergequeue_model.UpdateLive(ctx, e, "state", "reason", "position")
	return err
}

// gone says why an entry has to leave the queue, "" when it stays.
func gone(ctx context.Context, e *mergequeue_model.Entry, pr *issues_model.PullRequest) (string, *user_model.User, error) {
	switch {
	case pr.Issue.IsClosed:
		return "the change request was closed", nil, nil
	case pr.BaseBranch != e.BaseBranch:
		return "the target branch changed", nil, nil
	}
	head, err := headCommit(ctx, pr)
	if err != nil {
		return "", nil, err
	}
	if head != e.HeadCommitID {
		return "the source branch changed", nil, nil
	}
	if pr.IsWorkInProgress(ctx) {
		return "the change request was marked as work in progress", nil, nil
	}
	doer, err := user_model.GetUserByID(ctx, e.DoerID)
	if user_model.IsErrUserNotExist(err) {
		return "the user who added it no longer exists", nil, nil
	} else if err != nil {
		return "", nil, err
	}
	if !doer.IsActive || doer.ProhibitLogin {
		return "the user who added it can no longer sign in", nil, nil
	}
	return "", doer, nil
}

// entry handles one entry with a fresh copy of its request. stop ends the walk.
func (w *walk) entry(ctx context.Context, e *mergequeue_model.Entry) (stop bool, err error) {
	pr, err := issues_model.GetPullRequestByID(ctx, e.PullID)
	if issues_model.IsErrPullRequestNotExist(err) {
		return false, end(ctx, w.repo, e, mergequeue_model.StateRemoved, "the change request was closed")
	} else if err != nil {
		return true, err
	}
	if err := pr.LoadIssue(ctx); err != nil {
		return true, err
	}
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return true, err
	}
	// has_merged is committed before the notifier runs: this walk may be first to see a merge past the queue
	if pr.HasMerged {
		_, merger, err := user_model.GetPossibleUserByID(ctx, pr.MergerID)
		if err != nil {
			return true, err
		}
		if err := recordSkip(ctx, merger, pr, e); err != nil {
			return true, err
		}
		pushQueue(branchKey(e.RepoID, e.BaseBranch))
		return true, nil
	}
	reason, doer, err := gone(ctx, e, pr)
	if err != nil {
		return true, err
	} else if reason != "" {
		return false, end(ctx, w.repo, e, mergequeue_model.StateRemoved, reason)
	}
	foreign := w.foreign || pr.Flow != issues_model.PullRequestFlowGithub || pr.IsFromFork()

	if e.QueueCommitID == "" || e.BaseTreeID == "" || e.BaseTreeID != w.prevTree {
		if built, err := w.build(ctx, e, pr, doer, foreign); err != nil || !built {
			return err != nil, err
		}
	}
	state, cause, failed, err := checkOf(ctx, w.repo, w.branch, e.QueueCommitID)
	if err != nil {
		return true, err
	}
	if state == CheckFailure {
		return false, end(ctx, w.repo, e, mergequeue_model.StateDropped, clip("failed checks on the queue branch: "+strings.Join(failed, ", ")))
	}
	e.State, e.Reason = mergequeue_model.StateQueued, ""
	if state == CheckBlocked {
		e.State, e.Reason = mergequeue_model.StateBlocked, clip(cause)
	}
	if ok, err := mergequeue_model.UpdateLive(ctx, e, "state", "reason"); err != nil || !ok {
		return err != nil, err // ended meanwhile by a merge outside the queue
	}
	// only the head entry merges: an entry behind holds the content of those ahead (RD-25)
	if w.head && state == CheckSuccess {
		return w.merge(ctx, e, pr, doer, foreign)
	}
	return false, w.keep(ctx, e, foreign)
}

// keep leaves a live entry in place: the next one is built on its queue commit.
func (w *walk) keep(ctx context.Context, e *mergequeue_model.Entry, foreign bool) error {
	w.head, w.foreign = false, foreign
	return w.setPrev(ctx, e.QueueCommitID)
}

const maxReason = 2000

func clip(s string) string {
	if len(s) > maxReason {
		return strings.ToValidUTF8(s[:maxReason], "")
	}
	return s
}

func fmtFull(branch string, max int64) string {
	return fmt.Sprintf("The merge queue of %q is full (%d requests)", branch, max)
}

// QueueBranchName is where the queue commit of a request lives.
func QueueBranchName(index int64, target string) string {
	return fmt.Sprintf("%spr-%d/%s", mergequeue_model.QueueBranchPrefix, index, target)
}

// build makes the queue commit (target plus all ahead plus this request) without a working copy and without hooks,
// then emits the queue event. built is false when the entry was dropped or has ended meanwhile.
func (w *walk) build(ctx context.Context, e *mergequeue_model.Entry, pr *issues_model.PullRequest, doer *user_model.User, foreign bool) (built bool, err error) {
	const conflictReason = "conflicts with the target branch or the requests ahead of it: "
	mergeBase, err := git.MergeBase(ctx, w.repo, w.prev, e.HeadCommitID)
	if errors.Is(err, util.ErrNotExist) {
		return false, end(ctx, w.repo, e, mergequeue_model.StateDropped, conflictReason+"no common history")
	} else if err != nil {
		return false, w.unbuilt(ctx, e, err)
	}
	treeID, conflict, files, err := git.MergeTree(ctx, w.repo, w.prev, e.HeadCommitID, mergeBase)
	if err != nil {
		return false, w.unbuilt(ctx, e, err)
	} else if conflict {
		return false, end(ctx, w.repo, e, mergequeue_model.StateDropped, clip(conflictReason+strings.Join(files, ", ")))
	}
	tree, err := w.gitRepo.GetTree(ctx, treeID)
	if err != nil {
		return false, w.unbuilt(ctx, e, err)
	}
	sig := doer.NewGitSig()
	commit, err := w.gitRepo.CommitTree(ctx, sig, sig, tree, git.CommitTreeOpts{
		Parents:   []string{w.prev, e.HeadCommitID},
		Message:   fmt.Sprintf("Merge queue: #%d onto %s", pr.Index, w.branch),
		NoGPGSign: true,
	})
	if err != nil {
		return false, w.unbuilt(ctx, e, err)
	}
	name, sha := QueueBranchName(pr.Index, w.branch), commit.String()
	if err := git.UpdateRef(ctx, w.repo, git.BranchPrefix+name, sha); err != nil {
		return false, w.unbuilt(ctx, e, err)
	}
	// pusher 0: nobody pushed it, so no "recently pushed branch" prompt
	if err := repo_service.SyncBranchesToDB(ctx, w.repo.ID, 0, w.gitRepo, []string{name}, []string{sha}); err != nil {
		return false, w.unbuilt(ctx, e, err)
	}
	// the row is written before the event, so a fast status finds its entry
	e.QueueBranch, e.QueueCommitID, e.BaseTreeID = name, sha, w.prevTree
	ok, err := mergequeue_model.UpdateLive(ctx, e, "queue_branch", "queue_commit_id", "base_tree_id")
	if err != nil {
		return false, err
	} else if !ok {
		return false, removeQueueBranch(ctx, w.repo, name)
	}

	payload := &api.SlithubMergeQueuePayload{
		Action:      "checks_requested",
		Number:      pr.Index,
		PullRequest: convert.ToAPIPullRequest(ctx, pr, nil),
		QueueBranch: name,
		HeadSHA:     sha,
		BaseRef:     w.branch,
		Repository:  convert.ToRepo(ctx, w.repo, access_model.Permission{AccessMode: perm_model.AccessModeRead}),
		Sender:      convert.ToUser(ctx, doer, nil),
	}
	if err := webhook_service.PrepareWebhooks(ctx, webhook_service.EventSource{Repository: w.repo, Owner: w.repo.Owner}, webhook_module.HookEventMergeQueue, payload); err != nil {
		log.Error("merge queue: webhooks of %-v: %v", w.repo, err)
	}
	notifyMergeQueue(ctx, w.repo, doer, name, foreign, payload)
	return true, nil
}

// unbuilt: an error of git or the database is no conflict. The entry waits without a queue commit.
func (w *walk) unbuilt(ctx context.Context, e *mergequeue_model.Entry, cause error) error {
	e.State, e.QueueCommitID, e.BaseTreeID = mergequeue_model.StateQueued, "", ""
	if _, err := mergequeue_model.UpdateLive(ctx, e, "state", "queue_commit_id", "base_tree_id"); err != nil {
		log.Error("merge queue: entry %d: %v", e.ID, err)
	}
	return cause
}

func mergeStyle(ctx context.Context, repo *repo_model.Repository) repo_model.MergeStyle {
	cfg := repo.MustGetUnit(ctx, unit.TypePullRequests).PullRequestsConfig()
	for _, style := range []repo_model.MergeStyle{
		cfg.DefaultMergeStyle, repo_model.MergeStyleMerge, repo_model.MergeStyleRebase,
		repo_model.MergeStyleRebaseMerge, repo_model.MergeStyleSquash, repo_model.MergeStyleFastForwardOnly,
	} {
		if style != repo_model.MergeStyleManuallyMerged && cfg.IsMergeStyleAllowed(style) {
			return style
		}
	}
	return repo_model.MergeStyleMerge // no style is allowed: the merge is refused
}

// refusedCheck is true for an answer of CheckPullMergeable about the request, not a failure to answer.
func refusedCheck(err error) bool {
	for _, known := range []error{
		pull_service.ErrNotReadyToMerge, pull_service.ErrNoPermissionToMerge, pull_service.ErrIsClosed, pull_service.ErrHasMerged,
		pull_service.ErrIsWorkInProgress, pull_service.ErrNotMergeableState, pull_service.ErrDependenciesLeft, pull_service.ErrHeadCommitsNotAllVerified,
	} {
		if errors.Is(err, known) {
			return true
		}
	}
	return asymkey_service.IsErrWontSign(err)
}

// mergeFailure is the text of a refused merge; driver and git output never reach it.
func mergeFailure(err error) string {
	var rejected *git.ErrPushRejected
	switch {
	case errors.As(err, &rejected) && rejected.Message != "":
		return rejected.Message
	case rejected != nil:
		return "the push was rejected"
	case pull_service.IsErrMergeConflicts(err), pull_service.IsErrRebaseConflicts(err):
		return "merge conflicts"
	case pull_service.IsErrMergeUnrelatedHistories(err):
		return "unrelated histories"
	case pull_service.IsErrInvalidMergeStyle(err):
		return "the merge method is not allowed"
	}
	log.Error("merge queue: merge: %v", err)
	return "an internal error occurred"
}

// merge merges the head entry as the user who added it, with every check of that user's own merge.
func (w *walk) merge(ctx context.Context, e *mergequeue_model.Entry, pr *issues_model.PullRequest, doer *user_model.User, foreign bool) (stop bool, err error) {
	wait := func() (bool, error) {
		w.wait = true
		if _, logged := waitLogged.LoadOrStore(e.ID, true); !logged {
			log.Info("merge queue: %-v waits for its mergeability check", pr)
		}
		return false, w.keep(ctx, e, foreign)
	}
	if pr.IsChecking() { // before CheckPullMergeable, which would refuse it and so drop it (RD-24)
		pull_service.StartPullRequestCheckOnView(ctx, pr)
		return wait()
	}
	waitLogged.Delete(e.ID)

	perm, err := access_model.GetIndividualUserRepoPermission(ctx, w.repo, doer)
	if err != nil {
		return true, err
	}
	drop := func(why string) (bool, error) {
		return false, end(ctx, w.repo, e, mergequeue_model.StateDropped, clip("the merge was refused: "+why))
	}
	style := mergeStyle(ctx, w.repo)
	if err := pull_service.CheckPullMergeable(ctx, doer, &perm, pr, pull_service.MergeCheckTypeGeneral, style, false); err != nil {
		if errors.Is(err, pull_service.ErrIsChecking) {
			return wait()
		} else if refusedCheck(err) {
			return drop(err.Error())
		}
		return true, err
	}
	message, body, err := pull_service.GetDefaultMergeMessage(ctx, w.gitRepo, pr, style)
	if err != nil {
		return true, err
	}
	if body != "" {
		message += "\n\n" + body
	}
	// staleness is checked right before the merge (5.5): a moved target is rebuilt first
	if target, err := git.GetFullCommitID(ctx, w.repo, git.BranchPrefix+w.branch); err != nil {
		return true, err
	} else if target != w.prev {
		w.wait = true
		return true, nil
	}
	if head, err := headCommit(ctx, pr); err != nil {
		return true, err
	} else if head != e.HeadCommitID {
		return false, end(ctx, w.repo, e, mergequeue_model.StateRemoved, "the source branch changed")
	}
	// committed before the merge: its notifier and the push hook read it
	e.State = mergequeue_model.StateMerging
	if ok, err := mergequeue_model.UpdateLive(ctx, e, "state"); err != nil || !ok {
		return true, err
	}
	mergeErr := mergeFn(ctx, pr.ID, doer, style, e.HeadCommitID, message, false)
	if ctx.Err() != nil {
		return true, ctx.Err()
	}
	after, err := issues_model.GetPullRequestByID(ctx, pr.ID)
	if err != nil {
		return true, err
	}
	switch {
	case after.HasMerged:
		if err := end(ctx, w.repo, e, mergequeue_model.StateMerged, ""); err != nil {
			return true, err
		}
		if afterMergeHook != nil {
			afterMergeHook()
		}
		return false, w.toTarget(ctx)
	case mergeErr == nil:
		return true, fmt.Errorf("merge of pull %d reported success but the request is not merged", pr.ID)
	case pull_service.IsErrSHADoesNotMatch(mergeErr):
		return false, end(ctx, w.repo, e, mergequeue_model.StateRemoved, "the source branch changed")
	case git.IsErrPushOutOfDate(mergeErr): // the target moved during the merge: the next round rebuilds
		e.State, w.wait = mergequeue_model.StateQueued, true
		_, err := mergequeue_model.UpdateLive(ctx, e, "state")
		return true, err
	}
	return drop(mergeFailure(mergeErr))
}
