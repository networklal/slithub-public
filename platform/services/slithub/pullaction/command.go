// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pullaction

import (
	"context"
	"strings"

	auth_model "gitea.dev/models/auth"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/reqctx"
	slithub_auditmeta "gitea.dev/modules/slithub/auditmeta"
	context_service "gitea.dev/services/context"
	pull_service "gitea.dev/services/pull"
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"
)

var updateBranch = pull_service.Update // replaced in tests

// IsRebaseCommand is true when the whole comment is the command.
func IsRebaseCommand(body string) bool {
	return strings.TrimSpace(body) == "/rebase"
}

// CommandAllowed is true on a web or API request whose token, if any, may write repositories. Background jobs and
// incoming mail have no request store and run no command. A delegated request runs none either: it holds only the
// intersection of member and service account rights, which the update check does not see (BR-GOV-02-008, SEC-S40a).
func CommandAllowed(ctx context.Context) bool {
	store := reqctx.GetRequestDataStore(ctx)
	if store == nil {
		return false
	}
	if _, delegated := slithub_auditmeta.DelegateOf(ctx); delegated {
		return false
	}
	scope, isToken := store.GetData()["ApiTokenScope"].(auth_model.AccessTokenScope)
	if !isToken {
		return true
	}
	ok, err := scope.HasScope(auth_model.AccessTokenScopeWriteRepository)
	if err != nil {
		log.Error("rebase command: token scope: %v", err)
		return false
	}
	return ok
}

// headReachable is true when the request may rewrite the head repository. The comment route checks the token limits,
// the allow list, single sign-on and a pending deletion on the base repository only (SEC-09, BR-IAM-05-003).
func headReachable(ctx context.Context, doer *user_model.User, head *repo_model.Repository) bool {
	data := reqctx.GetRequestDataStore(ctx).GetData() // CommandAllowed has seen the store
	if scope, isToken := data["ApiTokenScope"].(auth_model.AccessTokenScope); isToken {
		publicOnly, err := scope.PublicOnly()
		if err != nil {
			log.Error("rebase command: token scope: %v", err)
			return false
		}
		// the rule of publicOnlyTokenDeniedRepo (services/context)
		if publicOnly {
			if head.LoadOwner(ctx) != nil || head.Owner == nil {
				return false
			}
			level, err := slithub_repovisibility_model.Of(ctx, head.ID, head.IsPrivate, head.Owner.Visibility) // slithub: BR-REPO-01-029
			if err != nil || level != slithub_repovisibility_model.Public {
				return false
			}
		}
	}
	// the gates of the update button on the head repository (BR-REPO-01-041)
	r := slithub_ssoenforce.Request{Data: data, Doer: doer}
	if web := context_service.GetWebContext(ctx); web != nil {
		r.Session = web.Session
	}
	return !slithub_ssoenforce.RefuseHeadRepo(ctx, head, r)
}

// runRebaseCommand rebases the source branch for a user the rebase button would serve. A failure is logged and the
// comment stays.
func runRebaseCommand(ctx context.Context, doer *user_model.User, issue *issues_model.Issue, comment *issues_model.Comment) {
	if comment == nil || comment.Type != issues_model.CommentTypeComment || !issue.IsPull || issue.IsClosed ||
		!IsRebaseCommand(comment.Content) || !CommandAllowed(ctx) {
		return
	}
	if err := issue.LoadPullRequest(ctx); err != nil {
		log.Error("rebase command: load change request of issue %d: %v", issue.ID, err)
		return
	}
	pr := issue.PullRequest
	if pr.HasMerged || pr.Flow != issues_model.PullRequestFlowGithub {
		return
	}
	if err := pr.LoadHeadRepo(ctx); err != nil {
		log.Error("rebase command: load head repository of %-v: %v", pr, err)
		return
	}
	if pr.HeadRepo == nil || !headReachable(ctx, doer, pr.HeadRepo) {
		return
	}
	allowed, err := pull_service.CheckUserAllowedToUpdate(ctx, pr, doer)
	if err != nil {
		log.Error("rebase command: check %-v: %v", pr, err)
		return
	}
	if !allowed.RebaseAllowed {
		return
	}
	if err := updateBranch(ctx, pr, doer, "", true); err != nil {
		log.Warn("rebase command: update %-v: %v", pr, err)
	}
}
