// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package mergequeue is the merge queue of a target branch (contract W18-CR05a, BR-CR-05-017, -019, -020).
package mergequeue

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	mergequeue_model "gitea.dev/models/slithub/mergequeue"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/globallock"
	"gitea.dev/modules/slithub/registry"
	audit_service "gitea.dev/services/audit"
	pull_service "gitea.dev/services/pull"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_automerge "gitea.dev/services/slithub/automerge"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// Audit actions (R7, R8).
var (
	ActionEnable  = audit_model.Define("merge_queue_enable", "Enabled a merge queue.")
	ActionDisable = audit_model.Define("merge_queue_disable", "Disabled a merge queue.")
	ActionAdd     = audit_model.Define("merge_queue_add", "Added a change request to a merge queue.")
	ActionRemove  = audit_model.Define("merge_queue_remove", "Removed a change request from a merge queue.")
	ActionJump    = audit_model.Define("merge_queue_jump", "Moved a change request to the top of a merge queue.")
	ActionSkip    = audit_model.Define("merge_queue_skip", "Merged a change request past the merge queue.")
)

// Refusal is a refused queue operation: an HTTP status and the text shown to the caller.
type Refusal struct {
	Status  int
	Message string
}

func (r *Refusal) Error() string { return r.Message }

func refuse(status int, message string) error { return &Refusal{Status: status, Message: message} }

// maxBranchName leaves room for the queue branch name in the branch table.
const maxBranchName = 200

func lockBranch(ctx context.Context, repoID int64, branch string) (globallock.ReleaseFunc, error) {
	return globallock.Lock(ctx, "slithub_merge_queue_"+branchKey(repoID, branch))
}

func isAdmin(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) bool {
	return doer != nil && doer.ID > 0 && access_model.IsUserRepoAdmin(ctx, repo, doer)
}

// AdminRefusal is the answer to a caller who is no administrator.
const AdminRefusal = "Only repository administrators can change merge queues"

func audit(ctx context.Context, doer *user_model.User, action audit_model.Action, repo *repo_model.Repository, before, after any) error {
	return slithub_audit.RecordTx(ctx, doer, action, audit_service.ScopeFromRepository(repo), before, after)
}

func of(branch string, index int64) map[string]any {
	return map[string]any{"branch": branch, "index": index}
}

// EnableBranch turns the queue of an existing branch on.
func EnableBranch(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, branch string) (*mergequeue_model.Branch, error) {
	if !isAdmin(ctx, doer, repo) {
		return nil, refuse(http.StatusForbidden, AdminRefusal)
	}
	exists, err := git_model.IsBranchExist(ctx, repo.ID, branch)
	if err != nil {
		return nil, err
	} else if !exists {
		return nil, refuse(http.StatusUnprocessableEntity, "Branch \""+branch+"\" does not exist")
	}
	if mergequeue_model.IsQueueBranch(branch) || len(branch) > maxBranchName {
		return nil, refuse(http.StatusUnprocessableEntity, "A merge queue cannot be enabled on \""+branch+"\"")
	}
	row, err := insertBranch(ctx, doer, repo, branch)
	if err != nil {
		return nil, err
	}
	prs, err := issues_model.GetUnmergedPullRequestsByBaseInfo(ctx, repo.ID, branch)
	if err != nil {
		return nil, err
	}
	for _, pr := range prs {
		if _, err := slithub_automerge.Cancel(ctx, doer, pr, "the target branch now uses a merge queue"); err != nil {
			return nil, err
		}
	}
	run(repo.ID, branch)
	return row, nil
}

func insertBranch(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, branch string) (*mergequeue_model.Branch, error) {
	release, err := lockBranch(ctx, repo.ID, branch)
	if err != nil {
		return nil, err
	}
	defer release()

	on, err := mergequeue_model.IsQueueBranchEnabled(ctx, repo.ID, branch)
	if err != nil {
		return nil, err
	} else if on {
		return nil, refuse(http.StatusUnprocessableEntity, "A merge queue is already enabled on \""+branch+"\"")
	}
	// a user branch in the kept namespace, made before the queue existed, would be overwritten
	if err := checkNamespace(ctx, repo); err != nil {
		return nil, err
	}
	row := &mergequeue_model.Branch{RepoID: repo.ID, BranchName: branch}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		if err := mergequeue_model.InsertBranch(ctx, row); err != nil {
			return err
		}
		return audit(ctx, doer, ActionEnable, repo, nil, map[string]any{"branch": branch})
	})
	return row, err
}

func checkNamespace(ctx context.Context, repo *repo_model.Repository) error {
	gitRepo, err := git.OpenRepository(ctx, repo)
	if err != nil {
		return err
	}
	defer gitRepo.Close()
	refs, err := gitRepo.GetRefsFiltered(ctx, git.BranchPrefix+strings.TrimSuffix(mergequeue_model.QueueBranchPrefix, "/"))
	if err != nil {
		return err
	}
	held, err := mergequeue_model.BranchNames(ctx, repo.ID)
	if err != nil {
		return err
	}
	for _, ref := range refs {
		name, ok := strings.CutPrefix(ref.Name, git.BranchPrefix)
		if ok && mergequeue_model.IsQueueBranch(name) && !slices.Contains(held, name) {
			return refuse(http.StatusUnprocessableEntity, "Delete the branches named slithub-queue first")
		}
	}
	return nil
}

// DisableBranch turns a queue of this repository off. The ID is read with the repository, so another repository's
// queue does not exist here (RD-27).
func DisableBranch(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, id int64) error {
	if !isAdmin(ctx, doer, repo) {
		return refuse(http.StatusForbidden, AdminRefusal)
	}
	row, err := mergequeue_model.GetBranchByRepoAndID(ctx, repo.ID, id)
	if err != nil {
		return err
	}
	return disableBranch(ctx, doer, repo, row.BranchName, "the merge queue was disabled")
}

// disableBranch checks no permission: DisableBranch does, and the only other caller is a branch delete the push hook
// already admitted.
func disableBranch(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, branch, reason string) error {
	release, err := lockBranch(ctx, repo.ID, branch)
	if err != nil {
		return err
	}
	defer release()

	rows, err := mergequeue_model.Branches(ctx, repo.ID)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(rows, func(b *mergequeue_model.Branch) bool { return b.BranchName == branch })
	if i < 0 {
		return nil
	}
	entries, err := mergequeue_model.LiveEntries(ctx, repo.ID, branch)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := end(ctx, repo, e, mergequeue_model.StateRemoved, reason); err != nil {
			return err
		}
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := mergequeue_model.DeleteBranch(ctx, repo.ID, rows[i].ID); err != nil {
			return err
		}
		return audit(ctx, doer, ActionDisable, repo, map[string]any{"branch": branch}, nil)
	})
}

// headCommit is the head of the request. PullRequest.HeadCommitID is not stored, so it is read from the ref.
func headCommit(ctx context.Context, pr *issues_model.PullRequest) (string, error) {
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return "", err
	}
	gitRepo, err := git.OpenRepository(ctx, pr.BaseRepo)
	if err != nil {
		return "", err
	}
	defer gitRepo.Close()
	sha, err := gitRepo.GetRefCommitID(ctx, pr.GetGitHeadRefName())
	if err == nil && sha == "" {
		err = errors.New("empty head commit")
	}
	return sha, err
}

const (
	refuseAdd    = "You are not allowed to add this change request to the merge queue"
	refuseRemove = "You are not allowed to remove this change request from the merge queue"
	refuseJump   = "You are not allowed to move this change request in the merge queue"
	notQueued    = "This change request is not in the merge queue"
)

// Rights says whether doer may move the request (allowed to merge) and may remove it (that, or its author).
func Rights(ctx context.Context, doer *user_model.User, perm access_model.Permission, pr *issues_model.PullRequest) (merge, remove bool, err error) {
	if doer == nil || doer.ID <= 0 {
		return false, false, nil
	}
	if err := pr.LoadIssue(ctx); err != nil {
		return false, false, err
	}
	merge, err = pull_service.IsUserAllowedToMerge(ctx, pr, perm, doer)
	return merge, merge || pr.Issue.IsPoster(doer.ID), err
}

// Add puts a request at the end of the queue of its target. unmet is slithub_approval.Unmet of the request, which
// only routers may compute (contract W18-CR04a 4.1).
func Add(ctx context.Context, doer *user_model.User, perm access_model.Permission, pr *issues_model.PullRequest, unmet []string) (*mergequeue_model.Entry, error) {
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return nil, err
	}
	if err := addEntry(ctx, doer, perm, pr, unmet); err != nil {
		return nil, err
	}
	run(pr.BaseRepoID, pr.BaseBranch)
	return mergequeue_model.LatestEntryByPull(ctx, pr.ID)
}

func addEntry(ctx context.Context, doer *user_model.User, perm access_model.Permission, pr *issues_model.PullRequest, unmet []string) error {
	release, err := lockBranch(ctx, pr.BaseRepoID, pr.BaseBranch)
	if err != nil {
		return err
	}
	defer release()

	on, err := mergequeue_model.IsQueueBranchEnabled(ctx, pr.BaseRepoID, pr.BaseBranch)
	if err != nil {
		return err
	} else if !on {
		return refuse(http.StatusUnprocessableEntity, "The target branch \""+pr.BaseBranch+"\" has no merge queue")
	}
	allowed, _, err := Rights(ctx, doer, perm, pr)
	if err != nil {
		return err
	} else if !allowed {
		return refuse(http.StatusForbidden, refuseAdd)
	}
	switch {
	case pr.HasMerged || pr.Issue.IsClosed:
		return refuse(http.StatusUnprocessableEntity, "Only open change requests can join the merge queue")
	case pr.IsWorkInProgress(ctx):
		return refuse(http.StatusUnprocessableEntity, "Work in progress change requests cannot join the merge queue")
	case pr.Status == issues_model.PullRequestStatusConflict:
		return refuse(http.StatusUnprocessableEntity, "This change request conflicts with the target branch")
	}
	if live, err := mergequeue_model.LiveEntryByPull(ctx, pr.ID); err != nil {
		return err
	} else if live != nil {
		return refuse(http.StatusUnprocessableEntity, "This change request is already in the merge queue")
	}
	entries, err := mergequeue_model.LiveEntries(ctx, pr.BaseRepoID, pr.BaseBranch)
	if err != nil {
		return err
	}
	scope, err := slithub_setting.ScopeOfRepo(ctx, pr.BaseRepo)
	if err != nil {
		return err
	}
	if max := registry.Int(registry.KeyMergeQueueMaxEntries, scope); int64(len(entries)) >= max {
		return refuse(http.StatusUnprocessableEntity, fmtFull(pr.BaseBranch, max))
	}
	if other := slices.DeleteFunc(slices.Clone(unmet), func(k string) bool { return k == "status_checks" }); len(other) > 0 {
		return refuse(http.StatusUnprocessableEntity, "Merge requirements other than status checks are not met: "+strings.Join(other, ", "))
	}
	head, err := headCommit(ctx, pr)
	if err != nil {
		return err
	}
	position := 1
	if n := len(entries); n > 0 {
		position = entries[n-1].Position + 1
	}
	if _, err := slithub_automerge.Cancel(ctx, doer, pr, "the change request joined the merge queue"); err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := db.Insert(ctx, &mergequeue_model.Entry{
			RepoID: pr.BaseRepoID, BaseBranch: pr.BaseBranch, PullID: pr.ID, Position: position,
			DoerID: doer.ID, HeadCommitID: head, State: mergequeue_model.StateQueued,
		}); err != nil {
			return err
		}
		return audit(ctx, doer, ActionAdd, pr.BaseRepo, nil, of(pr.BaseBranch, pr.Index))
	})
}

// Remove takes a request out of its queue.
func Remove(ctx context.Context, doer *user_model.User, perm access_model.Permission, pr *issues_model.PullRequest) error {
	return onEntry(ctx, pr, func(e *mergequeue_model.Entry) error {
		_, may, err := Rights(ctx, doer, perm, pr)
		if err != nil {
			return err
		} else if !may {
			return refuse(http.StatusForbidden, refuseRemove)
		}
		if err := removeQueueBranch(ctx, pr.BaseRepo, e.QueueBranch); err != nil {
			return err
		}
		waitLogged.Delete(e.ID)
		// the state and its audit event commit together (R8); no login in the reason, erasure does not clear it
		return db.WithTx(ctx, func(ctx context.Context) error {
			e.State, e.Reason, e.Position = mergequeue_model.StateRemoved, "removed by a user", 0
			changed, err := mergequeue_model.UpdateLive(ctx, e, "state", "reason", "position")
			if err != nil || !changed {
				return err
			}
			return audit(ctx, doer, ActionRemove, pr.BaseRepo, of(e.BaseBranch, pr.Index), nil)
		})
	})
}

// Jump moves a request to the top of its queue.
func Jump(ctx context.Context, doer *user_model.User, perm access_model.Permission, pr *issues_model.PullRequest) error {
	return onEntry(ctx, pr, func(e *mergequeue_model.Entry) error {
		may, _, err := Rights(ctx, doer, perm, pr)
		if err != nil {
			return err
		} else if !may {
			return refuse(http.StatusForbidden, refuseJump)
		}
		entries, err := mergequeue_model.LiveEntries(ctx, e.RepoID, e.BaseBranch)
		if err != nil {
			return err
		}
		return db.WithTx(ctx, func(ctx context.Context) error {
			next := 2
			for _, other := range entries {
				other.Position = 1
				if other.ID != e.ID {
					other.Position = next
					next++
				}
				if _, err := mergequeue_model.UpdateLive(ctx, other, "position"); err != nil {
					return err
				}
			}
			return audit(ctx, doer, ActionJump, pr.BaseRepo, nil, of(e.BaseBranch, pr.Index))
		})
	})
}

// onEntry runs fn on the live entry of the request under its queue lock, then processes the queue.
func onEntry(ctx context.Context, pr *issues_model.PullRequest, fn func(*mergequeue_model.Entry) error) error {
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return err
	}
	e, err := mergequeue_model.LiveEntryByPull(ctx, pr.ID)
	if err != nil {
		return err
	} else if e == nil {
		return refuse(http.StatusNotFound, notQueued)
	}
	err = func() error {
		release, err := lockBranch(ctx, e.RepoID, e.BaseBranch)
		if err != nil {
			return err
		}
		defer release()
		// read again: the walk that held the lock may have ended it
		if e, err = mergequeue_model.LiveEntryByPull(ctx, pr.ID); err != nil {
			return err
		} else if e == nil {
			return refuse(http.StatusNotFound, notQueued)
		}
		return fn(e)
	}()
	if err != nil {
		return err
	}
	run(pr.BaseRepoID, e.BaseBranch)
	return nil
}
