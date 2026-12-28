// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package conflict

import (
	"context"

	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	"gitea.dev/modules/session"
	pull_service "gitea.dev/services/pull"
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"
)

// Mode says where a resolution of the user goes.
type Mode int

const (
	ModeNone      Mode = iota // the user may not resolve
	ModeDirect                // a merge commit on the source branch
	ModeNewBranch             // the source branch refuses the user: a new branch
)

// ModeFor decides whether and how doer may resolve the conflicts of pr. Every failed lookup gives ModeNone.
// data and sess are those of the request, for the single sign-on and IP rules of the source repository's owner.
func ModeFor(ctx context.Context, data map[string]any, sess session.RawStore, doer *user_model.User, pr *issues_model.PullRequest) Mode {
	mode, err := modeFor(ctx, data, sess, doer, pr)
	if err != nil {
		log.Error("conflict mode of pull %d: %v", pr.ID, err)
		return ModeNone
	}
	return mode
}

func modeFor(ctx context.Context, data map[string]any, sess session.RawStore, doer *user_model.User, pr *issues_model.PullRequest) (Mode, error) {
	if doer == nil || pr.HasMerged || pr.Flow == issues_model.PullRequestFlowAGit || !git.DefaultFeatures().SupportGitMergeTree {
		return ModeNone, nil
	}
	if err := pr.LoadIssue(ctx); err != nil {
		return ModeNone, err
	}
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return ModeNone, err
	}
	if err := pr.LoadHeadRepo(ctx); err != nil {
		return ModeNone, err
	}
	if pr.Issue.IsClosed || pr.HeadRepo == nil || pr.HeadRepo.IsArchived || pr.HeadRepo.IsMirror || pr.BaseRepo.IsArchived {
		return ModeNone, nil
	}
	basePerm, err := access_model.GetDoerRepoPermission(ctx, pr.BaseRepo, doer)
	if err != nil || !basePerm.CanRead(unit.TypeCode) {
		return ModeNone, err
	}
	if pending, err := repodeletion_model.IsPending(ctx, pr.HeadRepoID); err != nil || pending {
		return ModeNone, err
	}
	// the route applies these rules to the target's owner only; the page reads and pushes the source repository
	if slithub_ssoenforce.Refuse(ctx, slithub_ssoenforce.Request{Data: data, Session: sess, Doer: doer, OwnerID: pr.HeadRepo.OwnerID}) != nil {
		return ModeNone, nil
	}

	// the source branch's rule is asked about the doer first: the push runs as the doer, so the push right a
	// maintainer edit lends from the poster would be refused by the hooks
	rule, err := git_model.GetFirstMatchProtectedBranchRule(ctx, pr.HeadRepoID, pr.HeadBranch)
	if err != nil {
		return ModeNone, err
	}
	if rule != nil {
		headPerm, err := access_model.GetDoerRepoPermission(ctx, pr.HeadRepo, doer)
		if err != nil {
			return ModeNone, err
		}
		rule.Repo = pr.HeadRepo
		if !rule.CanUserPush(ctx, doer, headPerm) {
			baseUnit, err := pr.BaseRepo.GetUnit(ctx, unit.TypePullRequests)
			if err != nil || !baseUnit.PullRequestsConfig().AllowMergeUpdate || !headPerm.CanWrite(unit.TypeCode) {
				return ModeNone, err
			}
			return ModeNewBranch, nil
		}
	}

	allowed, err := pull_service.CheckUserAllowedToUpdate(ctx, pr, doer)
	if err != nil || !allowed.MergeAllowed {
		return ModeNone, err
	}
	return ModeDirect, nil
}
