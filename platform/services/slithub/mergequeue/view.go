// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergequeue

import (
	"context"
	"slices"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	mergequeue_model "gitea.dev/models/slithub/mergequeue"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	actions_service "gitea.dev/services/actions"
	pull_service "gitea.dev/services/pull"
)

func checkOf(ctx context.Context, repo *repo_model.Repository, branch, sha string) (state, cause string, failed []string, err error) {
	res, err := pull_service.SlithubCommitStatusOf(ctx, repo, branch, sha)
	if err != nil {
		return "", "", nil, err
	}
	runs, err := actions_service.GetMergeQueueRuns(ctx, repo.ID, sha)
	if err != nil {
		return "", "", nil, err
	}
	state, cause, failed = CheckState(res, runs)
	return state, cause, failed, nil
}

// DefaultBranchOf is the queue shown when none is asked for: the default branch's, else the first enabled one.
func DefaultBranchOf(repo *repo_model.Repository, branches []*mergequeue_model.Branch) string {
	if len(branches) == 0 || slices.ContainsFunc(branches, func(b *mergequeue_model.Branch) bool { return b.BranchName == repo.DefaultBranch }) {
		return repo.DefaultBranch
	}
	return branches[0].BranchName
}

// View is an entry as the API and the queue page show it. A live entry's state is its check word.
func View(ctx context.Context, repo *repo_model.Repository, e *mergequeue_model.Entry) (*api.SlithubMergeQueueEntry, error) {
	v := &api.SlithubMergeQueueEntry{
		Position: e.Position, State: e.State, Reason: e.Reason, HeadSHA: e.HeadCommitID,
		QueueBranch: e.QueueBranch, QueueCommitID: e.QueueCommitID,
		AddedBy: &api.SlithubMergeQueueUser{Login: user_model.GhostUserName},
		Created: e.CreatedUnix.AsTime(), Updated: e.UpdatedUnix.AsTime(),
	}
	if pr, err := issues_model.GetPullRequestByID(ctx, e.PullID); err == nil {
		if err := pr.LoadIssue(ctx); err != nil {
			return nil, err
		}
		v.Index, v.Title = pr.Index, pr.Issue.Title
	} else if !issues_model.IsErrPullRequestNotExist(err) {
		return nil, err
	}
	if doer, err := user_model.GetUserByID(ctx, e.DoerID); err == nil {
		v.AddedBy.Login = doer.Name
	} else if !user_model.IsErrUserNotExist(err) {
		return nil, err
	}
	if !e.IsLive() {
		return v, nil
	}
	v.State, v.Reason = CheckPending, ""
	if e.QueueCommitID != "" {
		state, cause, _, err := checkOf(ctx, repo, e.BaseBranch, e.QueueCommitID)
		if err != nil {
			return nil, err
		}
		v.State, v.Cause = state, cause
	}
	return v, nil
}

// List returns one page of the live queue of a branch and its length.
func List(ctx context.Context, repo *repo_model.Repository, branch string, page db.ListOptions) ([]*api.SlithubMergeQueueEntry, int64, error) {
	entries, err := mergequeue_model.LiveEntries(ctx, repo.ID, branch)
	if err != nil {
		return nil, 0, err
	}
	total := int64(len(entries))
	if !page.IsListAll() {
		entries = util.PaginateSlice(entries, page.Page, page.PageSize)
	}
	list := make([]*api.SlithubMergeQueueEntry, 0, len(entries))
	for _, e := range entries {
		v, err := View(ctx, repo, e)
		if err != nil {
			return nil, 0, err
		}
		list = append(list, v)
	}
	return list, total, nil
}

// BoxData is the queue part of the merge box of a request.
type BoxData struct {
	Index                     int64
	Queued, CanAdd, CanRemove bool
	HideMergeForm             bool // queued and the viewer may not skip the queue (RD-26)
	Position, Total           int
	State, Cause              string
	Dropped, Removed          string // why the latest entry ended
}

// Box returns nil when the merge box has nothing to show. A read error shows nothing; CheckDirectMerge still refuses.
func Box(ctx context.Context, doer *user_model.User, perm access_model.Permission, issue *issues_model.Issue, hasPermToMerge bool) *BoxData {
	box, err := boxData(ctx, doer, perm, issue, hasPermToMerge)
	if err != nil {
		log.Error("merge queue box of issue %d: %v", issue.ID, err)
		return nil
	}
	return box
}

func boxData(ctx context.Context, doer *user_model.User, perm access_model.Permission, issue *issues_model.Issue, hasPermToMerge bool) (*BoxData, error) {
	pr := issue.PullRequest
	pr.Issue = issue
	latest, err := mergequeue_model.LatestEntryByPull(ctx, pr.ID)
	if err != nil {
		return nil, err
	}
	box := &BoxData{Index: pr.Index}
	if latest != nil && latest.IsLive() {
		if err := pr.LoadBaseRepo(ctx); err != nil {
			return nil, err
		}
		v, err := View(ctx, pr.BaseRepo, latest)
		if err != nil {
			return nil, err
		}
		entries, err := mergequeue_model.LiveEntries(ctx, latest.RepoID, latest.BaseBranch)
		if err != nil {
			return nil, err
		}
		box.Queued, box.Position, box.Total, box.State, box.Cause = true, v.Position, len(entries), v.State, v.Cause
		if _, box.CanRemove, err = Rights(ctx, doer, perm, pr); err != nil {
			return nil, err
		}
		may, err := maySkip(ctx, doer, pr)
		if err != nil {
			return nil, err
		}
		box.HideMergeForm = !may
		return box, nil
	}
	if latest != nil && latest.State == mergequeue_model.StateDropped {
		box.Dropped = latest.Reason
	} else if latest != nil && latest.State == mergequeue_model.StateRemoved {
		box.Removed = latest.Reason
	}
	if hasPermToMerge && !issue.IsClosed && !pr.HasMerged {
		if box.CanAdd, err = mergequeue_model.IsQueueBranchEnabled(ctx, pr.BaseRepoID, pr.BaseBranch); err != nil {
			return nil, err
		}
	}
	if !box.CanAdd && box.Dropped == "" && box.Removed == "" {
		return nil, nil
	}
	return box, nil
}
