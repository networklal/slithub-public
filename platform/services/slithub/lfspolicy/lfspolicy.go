// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package lfspolicy decides whether a repository accepts new Git LFS objects and changes the per user switch
// (contract W18-REPO0407 D14, BR-REPO-07-002).
package lfspolicy

import (
	"context"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/lfsuser"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// ActionUserSet records a change of the per user switch.
var ActionUserSet = audit_model.Define("lfs_user_set", "Turn Git LFS on or off for all repositories of a user.")

const (
	refusalPrefix = "Git LFS is disabled for this repository (rule lfs.enabled"
	refusalUser   = refusalPrefix + ", set at user scope)."
	refusalRepo   = refusalPrefix + ", set at repository scope)."
	refusalOrg    = refusalPrefix + ", set at organisation scope)."
	refusalRead   = refusalPrefix + ": the setting could not be read)."
)

// Refusal is "" when the LFS switches of the repository are on, else the text of the refusal. A read error refuses.
// The instance switch is not asked here (see Accepts). Every read uses ctx, so it works inside a transaction.
func Refusal(ctx context.Context, repo *repo_model.Repository) string {
	s, err := slithub_setting.ScopeOfRepo(ctx, repo)
	off := false
	if err == nil && !repo.Owner.IsOrganization() {
		off, err = lfsuser.IsOff(ctx, repo.OwnerID)
	}
	if err != nil {
		log.Error("slithub LFS switch of repository %d: %v", repo.ID, err)
		return refusalRead
	}
	if off {
		return refusalUser
	}
	eff := registry.Resolve(registry.KeyLFSEnabled, s)
	if eff.Value == true {
		return ""
	}
	if eff.Source == registry.ScopeRepo {
		return refusalRepo
	}
	return refusalOrg
}

// CheckFork refuses the fork of a repository with more LFS objects than lfs.fork_max_objects (BR-ADMIN-04-031).
func CheckFork(ctx context.Context, base *repo_model.Repository) error {
	count, err := git_model.CountLFSMetaObjects(ctx, base.ID)
	if err != nil {
		return err
	}
	limit := registry.Int(registry.KeyLFSForkMaxObjects, registry.Scope{Kind: registry.ScopeInstance})
	if count > limit {
		return util.ErrorWrap(util.ErrUnprocessableContent, "This repository has more than %d Git LFS objects and cannot be forked (rule %s). An administrator can raise the limit.", limit, registry.KeyLFSForkMaxObjects)
	}
	return nil
}

// Accepts reports whether the repository takes new LFS objects now: the instance switch is on and no switch below is off.
func Accepts(ctx context.Context, repo *repo_model.Repository) bool {
	return setting.LFS.StartServer && Refusal(ctx, repo) == ""
}

// AcceptsRepoID is Accepts for a repository ID.
func AcceptsRepoID(ctx context.Context, id int64) (bool, error) {
	repo, err := repo_model.GetRepositoryByID(ctx, id)
	if err != nil {
		return false, err
	}
	return Accepts(ctx, repo), nil
}

// UserEnabled reports whether the per user switch of user is on.
func UserEnabled(ctx context.Context, user *user_model.User) (bool, error) {
	off, err := lfsuser.IsOff(ctx, user.ID)
	return !off, err
}

// SetUser turns LFS on or off for all repositories of user; site administrators only.
func SetUser(ctx context.Context, doer, user *user_model.User, enabled bool) error {
	if doer == nil || !doer.IsAdmin {
		return util.ErrPermissionDenied
	}
	if user.IsOrganization() {
		return util.ErrorWrap(util.ErrUnprocessableContent, "user: rule user_scope: %s is an organisation; set lfs.enabled at organisation scope", user.Name)
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		changed, err := lfsuser.SetOff(ctx, user.ID, doer.ID, !enabled)
		if err != nil || !changed {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionUserSet, audit.ScopeFromUser(user),
			map[string]any{"enabled": !enabled}, map[string]any{"enabled": enabled})
	})
}

// LockedAbove reports a lock that the page or a write of scope written may not change: any lock except the one of
// that same scope.
func LockedAbove(eff registry.Effective, written registry.Scope) bool {
	return eff.Row != nil && eff.Row.Locked && (eff.Row.ScopeKind != written.Kind || eff.Row.ScopeID != written.ID)
}

// Decide reports whether saving want at scope written writes a value: not when it is the effective one already, and
// never against a lock above it.
func Decide(want bool, eff registry.Effective, written registry.Scope) (bool, error) {
	if eff.Value == want {
		return false, nil
	}
	if LockedAbove(eff, written) {
		return false, util.ErrorWrap(util.ErrAlreadyExist, "value: rule locked: %s is locked at %s scope", registry.KeyLFSEnabled, eff.LockedAt)
	}
	return true, nil
}
