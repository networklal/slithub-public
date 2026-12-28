// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergequeue

import (
	"context"
	"net/http"

	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	mergequeue_model "gitea.dev/models/slithub/mergequeue"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	slithub_setting "gitea.dev/services/slithub/setting"
)

const (
	refuseAutoOff   = "Auto-merge is turned off for this repository"
	refuseAutoQueue = "Auto-merge is not available on a branch with a merge queue"
	refuseQueued    = "This change request is in the merge queue; the queue merges it"
	refuseSkip      = "You are not allowed to merge this change request past the merge queue"
	stateUnreadable = "The merge queue state could not be read"
)

// maySkip is the base force merge rule and nothing else (RD-8).
func maySkip(ctx context.Context, doer *user_model.User, pr *issues_model.PullRequest) (bool, error) {
	if doer == nil || doer.ID <= 0 {
		return false, nil
	}
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return false, err
	}
	rule, err := git_model.GetFirstMatchProtectedBranchRule(ctx, pr.BaseRepoID, pr.BaseBranch)
	if err != nil {
		return false, err
	}
	admin := access_model.IsUserRepoAdmin(ctx, pr.BaseRepo, doer)
	if rule == nil {
		return admin, nil
	}
	return git_model.CanBypassBranchProtection(ctx, rule, doer, admin), nil
}

// CheckDirectMerge guards a user's merge of a request (D8): status 0 means no refusal. It fails closed.
func CheckDirectMerge(ctx context.Context, doer *user_model.User, _ access_model.Permission, pr *issues_model.PullRequest, whenChecksSucceed, force bool) (status int, message string) {
	unreadable := func(err error) (int, string) {
		log.Error("merge queue: check merge of %-v: %v", pr, err)
		return http.StatusInternalServerError, stateUnreadable
	}
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return unreadable(err)
	}
	if whenChecksSucceed {
		scope, err := slithub_setting.ScopeOfRepo(ctx, pr.BaseRepo)
		if err != nil {
			return unreadable(err)
		}
		if !registry.Bool(registry.KeyAutomergeEnabled, scope) {
			return http.StatusMethodNotAllowed, refuseAutoOff
		}
		on, err := mergequeue_model.IsQueueBranchEnabled(ctx, pr.BaseRepoID, pr.BaseBranch)
		if err != nil {
			return unreadable(err)
		} else if on {
			return http.StatusMethodNotAllowed, refuseAutoQueue
		}
	}
	e, err := mergequeue_model.LiveEntryByPull(ctx, pr.ID)
	if err != nil {
		return unreadable(err)
	} else if e == nil {
		return 0, ""
	}
	if !force {
		return http.StatusMethodNotAllowed, refuseQueued
	}
	may, err := maySkip(ctx, doer, pr)
	if err != nil {
		return unreadable(err)
	} else if !may {
		return http.StatusMethodNotAllowed, refuseSkip
	}
	return 0, ""
}
