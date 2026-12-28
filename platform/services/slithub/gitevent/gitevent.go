// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package gitevent records clones, fetches and pushes over SSH and HTTP as audit events when the
// audit.git_events switch is on for the repository (contract S40 section 4.3, BR-GOV-02-009).
package gitevent

import (
	"context"
	"strings"

	asymkey_model "gitea.dev/models/asymkey"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_setting "gitea.dev/services/slithub/setting"
)

var (
	ActionGitFetch = audit_model.Define("git_fetch", "Fetched {repository} over {protocol} ({actor_type}).")
	ActionGitPush  = audit_model.Define("git_push", "Pushed to {repository} over {protocol} ({actor_type}).")
)

// Actor types of metadata.actor_type (contract S40 section 2).
const (
	ActorKey       = "key"
	ActorDeployKey = "deploy_key"
	ActorToken     = "token"
	ActorOAuth     = "oauth"
	ActorActions   = "actions"
	ActorUser      = "user"
)

func actionOf(verb string) (audit_model.Action, bool) {
	switch verb {
	case git.CmdVerbUploadPack, "upload-pack":
		return ActionGitFetch, true
	case git.CmdVerbReceivePack, "receive-pack":
		return ActionGitPush, true
	}
	return "", false
}

// RecordServ records an SSH operation (hook 7); a failure is logged and counted, never refuses the operation.
func RecordServ(ctx context.Context, doer *user_model.User, key *asymkey_model.PublicKey, repo *repo_model.Repository, verb string) {
	actorType := ActorKey
	if key != nil && key.Type == asymkey_model.KeyTypeDeploy {
		actorType = ActorDeployKey
	}
	record(ctx, doer, repo, verb, "ssh", actorType)
}

// RecordHTTP records an HTTP operation at the reference advertisement (hook 8); credential is the request's
// ContextDataKeyAuthCredential value. Anonymous operations are not recorded.
func RecordHTTP(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, service, credential string) {
	if doer == nil {
		return
	}
	record(ctx, doer, repo, service, "http", httpActorType(doer, credential)) // slithub: BR-GOV-02-009
}

// httpActorType is the actor_type of an HTTP operation by doer.
func httpActorType(doer *user_model.User, credential string) string {
	switch {
	case doer.ID == user_model.ActionsUserID:
		return ActorActions
	case strings.HasPrefix(credential, "access-token:"):
		return ActorToken
	case strings.HasPrefix(credential, "oauth2-grant:"):
		return ActorOAuth
	}
	return ActorUser
}

func record(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, verb, protocol, actorType string) {
	action, ok := actionOf(verb)
	if !ok || doer == nil || repo == nil {
		return
	}
	scope, err := slithub_setting.ScopeOfRepo(ctx, repo)
	if err != nil {
		log.Error("slithub gitevent: scope of %s: %v", repo.FullName(), err)
		return
	}
	if !registry.Bool(registry.KeyAuditGitEvents, scope) {
		return
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTxWith(ctx, doer, action, audit.ScopeFromRepository(repo), nil, nil,
			map[string]any{"actor_type": actorType, "protocol": protocol, "repository": repo.FullName()})
	})
	if err != nil {
		slithub_audit_model.WriteFailures.Inc()
		log.Error("slithub gitevent: record %s: %v", action, err)
	}
}
