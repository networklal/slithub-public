// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package forkonly holds BR-CR-07-001 Rule 3: without write access to the code, a change to a protected
// branch is proposed only from a fork. Both functions are for requests that stay inside one repository.
package forkonly

import (
	"context"
	"strings"

	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	branchrule_model "gitea.dev/models/slithub/branchrule"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
)

func refusal(rule *git_model.ProtectedBranch) error {
	return util.NewPermissionDeniedErrorf("the target is protected by the branch rule %q: without write access to the code, propose the change from a fork", rule.RuleName)
}

// CheckPush refuses a refs/for push by a pusher without code write (the caller checks that) when base is
// protected, unless it updates an open request of this pusher. The refusal wraps util.ErrPermissionDenied.
func CheckPush(ctx context.Context, repoID int64, pusherName, base, topic string) error {
	rule, err := branchrule_model.GuardedRule(ctx, repoID, base) // slithub: BR-REPO-05-001 the default rule only stops force push and deletion
	if err != nil || rule == nil {
		return err
	}
	// the head branch exactly as agit.ProcReceive names it
	prefix := strings.ToLower(pusherName) + "/"
	if !strings.HasPrefix(topic, prefix) {
		topic = prefix + topic
	}
	_, err = issues_model.GetUnmergedPullRequest(ctx, repoID, repoID, topic, base, issues_model.PullRequestFlowAGit)
	if issues_model.IsErrPullRequestNotExist(err) {
		return refusal(rule)
	}
	return err
}

// CheckRetarget refuses moving a refs/for request onto a protected branch by a doer without code write,
// who could otherwise push to an open branch and then change the target.
func CheckRetarget(ctx context.Context, pr *issues_model.PullRequest, doer *user_model.User, target string) error {
	if pr.Flow != issues_model.PullRequestFlowAGit {
		return nil
	}
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return err
	}
	perm, err := access_model.GetDoerRepoPermission(ctx, pr.BaseRepo, doer)
	if err != nil || perm.CanWrite(unit.TypeCode) {
		return err
	}
	rule, err := branchrule_model.GuardedRule(ctx, pr.BaseRepoID, target) // slithub: BR-REPO-05-001
	if err != nil || rule == nil {
		return err
	}
	return refusal(rule)
}
