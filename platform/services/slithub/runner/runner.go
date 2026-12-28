// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package runner holds the runner and job limit rules of contract S10 (decision contract C6): the registration
// gate, audited runner changes, the task hand-out cap, log masking and caps, job and run timeouts, size limits and
// the dispatch-input role. It imports no services/actions package, because services/actions imports it.
package runner

import (
	"context"
	"errors"
	"fmt"
	"sync"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	slithub_runner_model "gitea.dev/models/slithub/runner"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// Refusal texts; MsgRegistrationDisabled is shown on the web as slithub.actions.runner_registration_disabled, MsgPersistentRefused travels only over the runner RPC.
const (
	MsgRegistrationDisabled = "Runner registration is disabled by the administrator (rule actions.runner_registration_enabled)."
	MsgPersistentRefused    = "Only ephemeral runners may register (rule actions.allow_persistent_runners)."
	// MsgSharedTokensOff is shown on the web as slithub.actions.runner_shared_tokens_off (contract S39, BR-IAM-05-016).
	MsgSharedTokensOff = "shared runner registration tokens are disabled (actions.runner_auth_tokens); register with a runner authentication token"
)

var (
	ErrRegistrationDisabled = util.NewPermissionDeniedErrorf(MsgRegistrationDisabled)
	ErrPersistentRefused    = util.NewPermissionDeniedErrorf(MsgPersistentRefused)
	ErrSharedTokensOff      = util.NewPermissionDeniedErrorf(MsgSharedTokensOff)
)

// IssueToken returns the active registration token of the scope, creating (and auditing) one when there is none
// or the latest is inactive (C6 4.1). doer is nil for the command line.
func IssueToken(ctx context.Context, doer *user_model.User, ownerID, repoID int64) (*actions_model.ActionRunnerToken, error) {
	if authTokensOnly() {
		return nil, ErrSharedTokensOff
	}
	if !slithub_runner_model.RegistrationEnabled(ctx, ownerID, repoID) {
		return nil, ErrRegistrationDisabled
	}
	token, err := actions_model.GetLatestRunnerToken(ctx, ownerID, repoID)
	if err == nil && token.IsActive {
		return token, nil
	}
	if err != nil && !errors.Is(err, util.ErrNotExist) {
		return nil, err
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		var err error
		if token, err = actions_model.NewRunnerToken(ctx, ownerID, repoID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRunnerTokenCreate, auditScope(ctx, ownerID, repoID), nil,
			map[string]any{"owner_id": ownerID, "repo_id": repoID})
	})
	return token, err
}

// ResetToken always creates a new token of the scope and audits the reset (C6 4.1a).
func ResetToken(ctx context.Context, doer *user_model.User, ownerID, repoID int64) (*actions_model.ActionRunnerToken, error) {
	if authTokensOnly() {
		return nil, ErrSharedTokensOff
	}
	if !slithub_runner_model.RegistrationEnabled(ctx, ownerID, repoID) {
		return nil, ErrRegistrationDisabled
	}
	var token *actions_model.ActionRunnerToken
	err := db.WithTx(ctx, func(ctx context.Context) error {
		var oldID int64
		if old, err := actions_model.GetLatestRunnerToken(ctx, ownerID, repoID); err == nil {
			oldID = old.ID
		} else if !errors.Is(err, util.ErrNotExist) {
			return err
		}
		var err error
		if token, err = actions_model.NewRunnerToken(ctx, ownerID, repoID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRunnerTokenReset, auditScope(ctx, ownerID, repoID),
			map[string]any{"owner_id": ownerID, "repo_id": repoID, "token_id": oldID},
			map[string]any{"owner_id": ownerID, "repo_id": repoID, "token_id": token.ID})
	})
	return token, err
}

// CheckRegister refuses a registration while the switch is off at the token's scope, or a persistent runner
// unless actions.allow_persistent_runners (C6 4.2).
func CheckRegister(ctx context.Context, token *actions_model.ActionRunnerToken, ephemeral bool) error {
	if !slithub_runner_model.RegistrationEnabled(ctx, token.OwnerID, token.RepoID) {
		return ErrRegistrationDisabled
	}
	if !ephemeral && !registry.Bool(registry.KeyActionsAllowPersistentRunners, registry.Scope{Kind: registry.ScopeInstance}) {
		return ErrPersistentRefused
	}
	return nil
}

// Register creates the runner, marks the token used and audits runner_register in one transaction (C6 4.2).
func Register(ctx context.Context, runner *actions_model.ActionRunner, token *actions_model.ActionRunnerToken) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := actions_model.CreateRunner(ctx, runner); err != nil {
			return fmt.Errorf("create runner: %w", err)
		}
		token.IsActive = true
		if err := actions_model.UpdateRunnerToken(ctx, token, "is_active"); err != nil {
			return fmt.Errorf("update runner token: %w", err)
		}
		return slithub_audit.RecordTx(ctx, nil, ActionRunnerRegister, auditScope(ctx, runner.OwnerID, runner.RepoID), nil, map[string]any{
			"runner_id": runner.ID, "name": runner.Name, "version": runner.Version, "labels": runner.AgentLabels, "ephemeral": runner.Ephemeral,
		})
	})
}

func runnerState(r *actions_model.ActionRunner) map[string]any {
	return map[string]any{"name": r.Name, "description": r.Description, "disabled": r.IsDisabled}
}

// Delete removes the runner and audits runner_delete (C6 4.3). Permission checks stay with the caller (upstream).
func Delete(ctx context.Context, doer *user_model.User, runner *actions_model.ActionRunner) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := actions_model.DeleteRunner(ctx, runner.ID); err != nil {
			return err
		}
		if err := slithub_runner_model.DeleteAuth(ctx, runner.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRunnerDelete, auditScope(ctx, runner.OwnerID, runner.RepoID),
			map[string]any{"runner_id": runner.ID, "name": runner.Name}, nil)
	})
}

// SetDisabled disables or enables the runner and audits runner_update when it changes (C6 4.3).
func SetDisabled(ctx context.Context, doer *user_model.User, runner *actions_model.ActionRunner, disabled bool) error {
	if runner.IsDisabled == disabled {
		return nil
	}
	before := runnerState(runner)
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := actions_model.SetRunnerDisabled(ctx, runner, disabled); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRunnerUpdate, auditScope(ctx, runner.OwnerID, runner.RepoID), before, runnerState(runner))
	})
}

// UpdateDescription stores runner.Description (already set by the caller) and audits runner_update (C6 4.3).
func UpdateDescription(ctx context.Context, doer *user_model.User, runner *actions_model.ActionRunner) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		old, err := actions_model.GetRunnerByID(ctx, runner.ID)
		if err != nil {
			return err
		}
		if err := actions_model.UpdateRunner(ctx, runner, "description"); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRunnerUpdate, auditScope(ctx, runner.OwnerID, runner.RepoID), runnerState(old), runnerState(runner))
	})
}

// HoldTasks reports whether the runner gets no task now (C6 4.4): registration off at its scope, or
// actions.max_running_tasks tasks already running. A count error holds.
func HoldTasks(ctx context.Context, runner *actions_model.ActionRunner) bool {
	if !slithub_runner_model.RegistrationEnabled(ctx, runner.OwnerID, runner.RepoID) {
		return true
	}
	n, err := db.Count[actions_model.ActionTask](ctx, actions_model.FindTaskOptions{Status: actions_model.StatusRunning})
	if err != nil {
		return true
	}
	return n >= registry.Int(registry.KeyActionsMaxRunningTasks, registry.Scope{Kind: registry.ScopeInstance})
}

// shortcut: process-wide lock, single node; a database lock row if the platform ever runs two nodes
var pickMu sync.Mutex

// HoldPick serialises the running-task count and the pick (C6 4.4 "at most", X8-19): it locks pickMu and, when
// HoldTasks holds the runner, unlocks and returns hold true; else it returns the unlock (safe to call twice), which the
// caller runs as soon as the task was created.
func HoldPick(ctx context.Context, runner *actions_model.ActionRunner) (release func(), hold bool) {
	pickMu.Lock()
	if HoldTasks(ctx, runner) {
		pickMu.Unlock()
		return nil, true
	}
	return sync.OnceFunc(pickMu.Unlock), false
}
