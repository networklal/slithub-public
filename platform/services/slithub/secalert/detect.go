// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package secalert

import (
	"context"
	"strings"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	model "gitea.dev/models/slithub/secalert"
	"gitea.dev/modules/log"
	"gitea.dev/modules/private"
	"gitea.dev/modules/slithub/registry"
	gitea_context "gitea.dev/services/context"
	"gitea.dev/services/slithub/pushrule"
)

// Detect runs at the end of the pre-receive hook, after every refusal check passed (003, contract S37 section 4).
// It never refuses a push: errors are logged.
func Detect(ctx *gitea_context.PrivateContext, env []string, opts *private.HookOptions) {
	if err := detect(ctx, ctx.Repo.Repository, opts.IsWiki, opts.UserID, opts.NewCommitIDs, func(newID string, limit int) ([]pushrule.Finding, error) {
		return pushrule.Findings(ctx, ctx.Repo.GitRepo, env, newID, limit)
	}); err != nil {
		log.Error("secret alerts: %s: %v", ctx.Repo.Repository.FullName(), err)
	}
}

// finder scans one pushed ref for at most limit findings.
type finder func(newID string, limit int) ([]pushrule.Finding, error)

// shouldScan is false for a wiki push, scanning off (one primary-key read, no git process) and push.reject_secrets
// on (the push rule refuses such pushes itself).
func shouldScan(ctx context.Context, repo *repo_model.Repository, isWiki bool) (bool, error) {
	if isWiki {
		return false, nil
	}
	s, err := model.GetSetting(ctx, repo.ID)
	if err != nil || !s.SecretScanning {
		return false, err
	}
	rules, _, _, err := pushrule.Load(ctx, repo)
	if err != nil {
		return false, err
	}
	return !rules.RejectSecrets, nil
}

func detect(ctx context.Context, repo *repo_model.Repository, isWiki bool, pusherID int64, newIDs []string, find finder) error {
	if ok, err := shouldScan(ctx, repo, isWiki); err != nil || !ok {
		return err
	}
	limit := int(registry.Int(registry.KeySecretAlertsPushMax, registry.Scope{Kind: registry.ScopeInstance}))
	var found []pushrule.Finding
	for _, id := range newIDs {
		if strings.Trim(id, "0") == "" || len(found) > limit {
			continue
		}
		f, err := find(id, limit+1-len(found)) // one more than stored tells whether findings were skipped
		if err != nil {
			return err
		}
		found = append(found, f...)
	}
	if len(found) > limit {
		log.Warn("secret alerts: %s: more than %d findings in one push, the rest skipped (secret_alerts.push_max)", repo.FullName(), limit)
		found = found[:limit]
	}
	return store(ctx, repo, pusherID, found)
}

// store inserts each finding not stored yet as an open detected alert of the pusher; the title never holds the path.
func store(ctx context.Context, repo *repo_model.Repository, pusherID int64, found []pushrule.Finding) error {
	if len(found) == 0 {
		return nil
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		for _, f := range found {
			has, err := model.Exists(ctx, repo.ID, f.Commit, f.Path, f.Pattern)
			if err != nil {
				return err
			}
			if has {
				continue
			}
			if err := model.CreateAlert(ctx, &model.Alert{
				RepoID: repo.ID, State: model.StateOpen, Kind: model.KindDetected, Title: f.Pattern + " detected",
				CommitSHA: f.Commit, Path: f.Path, Pattern: f.Pattern, AuthorID: pusherID,
			}); err != nil {
				return err
			}
		}
		return nil
	})
}
