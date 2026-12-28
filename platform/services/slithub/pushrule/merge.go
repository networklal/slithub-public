// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/log"
	"gitea.dev/services/audit"
	gitea_context "gitea.dev/services/context"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// mergeCommits lists the commits newID brings to the branch at oldID. A change request merge pushes commits that
// refs/pull/<n>/head already holds; this lists them without relying on which refs hold them (X18a 4.7).
func mergeCommits(ctx context.Context, gitRepo *git.Repository, env []string, oldID, newID string) ([]string, error) {
	out, _, err := gitcmd.NewCommand("rev-list").AddDynamicArguments(newID).AddArguments("--not").AddDynamicArguments(oldID).
		WithRepo(gitRepo).WithEnv(env).RunStdString(ctx)
	if err != nil {
		return nil, err
	}
	return strings.Fields(out), nil
}

// RefuseMerge runs push.require_signed_commits over every commit a change request merge brings to its base branch and
// writes the answer (403 with the rule text, 500 on an error); true when it wrote. merge is false for any other push,
// which CheckRef judges by the commits it brings (BR-REPO-06-009 Rule 5).
func RefuseMerge(ctx *gitea_context.PrivateContext, env []string, oldID, newID string, ref git.RefName, merge bool) bool { // slithub: BR-REPO-06-009
	if !merge || !ref.IsBranch() || strings.Trim(oldID, "0") == "" || strings.Trim(newID, "0") == "" {
		return false
	}
	repo := ctx.Repo.Repository
	rules, src, _, err := Load(ctx, repo)
	if err != nil {
		ctx.PrivateInternalErrorf("push rules: %v", err)
		return true
	}
	if !rules.RequireSignedCommits {
		return false
	}
	if synced, err := inBase(ctx, repo, newID); err != nil {
		ctx.PrivateInternalErrorf("push rules: %v", err)
		return true
	} else if synced {
		return false
	}
	commits, err := mergeCommits(ctx, ctx.Repo.GitRepo, env, oldID, newID)
	if err != nil {
		ctx.PrivateInternalErrorf("push rules: %v", err)
		return true
	}
	c := &compiled{Rules: &Rules{RequireSignedCommits: true, RejectPartialSignatures: rules.RejectPartialSignatures}, gitRepo: ctx.Repo.GitRepo, env: env}
	doer := ctx.Doer
	for _, sha := range commits {
		r, err := c.checkCommit(ctx, sha)
		if err != nil {
			ctx.PrivateInternalErrorf("push rules: %v", err)
			return true
		}
		if r == nil {
			continue
		}
		after := map[string]any{"rule": r.key, "ref": ref.String(), "commit": r.commit, "path": r.path, "rules_from": src.FullName()}
		if err := db.WithTx(ctx, func(ctx context.Context) error {
			return slithub_audit.RecordTx(ctx, doer, ActionPushReject, audit.ScopeFromRepository(repo), nil, after)
		}); err != nil {
			log.Error("push rules: record push_reject in %s: %v", repo.FullName(), err)
		}
		ctx.PrivateUserErrorf(http.StatusForbidden, "%s", fmt.Sprintf("Push refused by push rule %s of %s: %s (ref %s, commit %s)", r.key, src.FullName(), r.reason, ref.String(), r.commit))
		return true
	}
	return false
}
