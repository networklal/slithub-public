// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner

import (
	"context"
	"errors"
	"slices"
	"strings"
	"uuid"

	runnerv1 "gitea.dev/actionslib/runner/v1"
	actions_model "gitea.dev/models/actions"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_runner_model "gitea.dev/models/slithub/runner"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/credtype"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	slithub_audit "gitea.dev/services/slithub/audit"

	"connectrpc.com/connect"
)

// Per-runner authentication tokens (contract S39 section 4.3, BR-IAM-05-016).
const (
	MsgAuditorReadOnly = "Auditors have read-only access."
	MsgRunnerNameRule  = "rule name: a runner needs a name"
	// capabilityCancelling mirrors the wire string of routers/api/actions/runner (runnerCapabilityCancelling).
	capabilityCancelling = "cancelling"
	// lastEightLen is the length of the stored token tail, a column width (VARCHAR(8)), not a limit.
	lastEightLen = 8
)

var errAuthTokenNotFound = errors.New("runner authentication token not found")

// CreateOptions is the body of POST .../actions/runners.
type CreateOptions struct {
	Name        string
	Description string
	Labels      []string
	Ephemeral   *bool
}

func authTokensOnly() bool {
	return registry.Bool(registry.KeyActionsRunnerAuthTokens, registry.Scope{Kind: registry.ScopeInstance})
}

// mayManage refuses (403) a doer who may not manage runners of the scope: the auditor class, and anyone but a site
// administrator, the organisation owner, the repository administrator or the user for their own runners (R5).
func mayManage(ctx context.Context, doer *user_model.User, ownerID, repoID int64) error {
	if doer == nil {
		return util.ErrPermissionDenied
	}
	class, _, err := slithub_userclass_model.Class(ctx, doer)
	if err != nil {
		return err
	}
	if class == slithub_userclass_model.ClassAuditor {
		return util.NewPermissionDeniedErrorf(MsgAuditorReadOnly)
	}
	if doer.IsAdmin {
		return nil
	}
	switch {
	case repoID != 0:
		repo, err := repo_model.GetRepositoryByID(ctx, repoID)
		if err != nil {
			return err
		}
		if access_model.IsUserRepoAdmin(ctx, repo, doer) {
			return nil
		}
	case ownerID != 0:
		if doer.ID == ownerID {
			return nil
		}
		if owner, err := organization.IsOrganizationOwner(ctx, ownerID, doer.ID); err != nil {
			return err
		} else if owner {
			return nil
		}
	}
	return util.ErrPermissionDenied
}

func lastEight(token string) string {
	if len(token) < lastEightLen {
		return token
	}
	return token[len(token)-lastEightLen:]
}

// CreateRunner creates a runner of the scope with its own authentication token (slrt_) and records runner_create.
// The returned runner carries the token value in Token, returned once.
func CreateRunner(ctx context.Context, doer *user_model.User, ownerID, repoID int64, opts CreateOptions) (*actions_model.ActionRunner, error) {
	if err := mayManage(ctx, doer, ownerID, repoID); err != nil {
		return nil, err
	}
	if !slithub_runner_model.RegistrationEnabled(ctx, ownerID, repoID) {
		return nil, ErrRegistrationDisabled
	}
	ephemeral := opts.Ephemeral == nil || *opts.Ephemeral
	if !ephemeral && !registry.Bool(registry.KeyActionsAllowPersistentRunners, registry.Scope{Kind: registry.ScopeInstance}) {
		return nil, ErrPersistentRefused
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		return nil, util.ErrorWrap(util.ErrUnprocessableContent, MsgRunnerNameRule)
	}
	r := &actions_model.ActionRunner{
		UUID:        uuid.New().String(),
		Name:        util.EllipsisDisplayString(name, 255),
		OwnerID:     ownerID,
		RepoID:      repoID,
		Description: opts.Description,
		AgentLabels: opts.Labels,
		Ephemeral:   ephemeral,
	}
	r.GenerateAndFillToken()
	return r, db.WithTx(ctx, func(ctx context.Context) error {
		if err := actions_model.CreateRunner(ctx, r); err != nil {
			return err
		}
		if err := slithub_runner_model.SaveAuth(ctx, &slithub_runner_model.Auth{
			RunnerID: r.ID, TokenLastEight: lastEight(r.Token), CreatedBy: doer.ID, CreatedUnix: timeutil.TimeStampNow(),
		}); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRunnerCreate, auditScope(ctx, r.OwnerID, r.RepoID), nil, map[string]any{
			"runner_id": r.ID, "name": r.Name, "owner_id": r.OwnerID, "repo_id": r.RepoID, "ephemeral": r.Ephemeral, "token_last_eight": lastEight(r.Token),
		})
	})
}

// authRow returns the slithub_runner_auth row of r, a new one when the runner registered with a shared token.
func authRow(ctx context.Context, doer *user_model.User, r *actions_model.ActionRunner) (*slithub_runner_model.Auth, error) {
	a, err := slithub_runner_model.GetAuth(ctx, r.ID)
	if err != nil || a != nil {
		return a, err
	}
	return &slithub_runner_model.Auth{RunnerID: r.ID, CreatedBy: doer.ID, CreatedUnix: timeutil.TimeStampNow()}, nil
}

// RotateToken gives r a new authentication token; the old one stops at the runner's next call (016 #4). Owner,
// repository, labels and the ephemeral flag stay, so the new token reaches no more than the runner did.
func RotateToken(ctx context.Context, doer *user_model.User, r *actions_model.ActionRunner) (*actions_model.ActionRunner, error) {
	if err := mayManage(ctx, doer, r.OwnerID, r.RepoID); err != nil {
		return nil, err
	}
	return r, db.WithTx(ctx, func(ctx context.Context) error {
		a, err := authRow(ctx, doer, r)
		if err != nil {
			return err
		}
		before := a.TokenLastEight
		r.GenerateAndFillToken()
		if err := actions_model.UpdateRunner(ctx, r, "token_hash", "token_salt"); err != nil {
			return err
		}
		a.TokenLastEight, a.RotatedUnix, a.RevokedUnix = lastEight(r.Token), timeutil.TimeStampNow(), 0
		if err := slithub_runner_model.SaveAuth(ctx, a); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRunnerTokenRotate, auditScope(ctx, r.OwnerID, r.RepoID),
			map[string]any{"runner_id": r.ID, "token_last_eight": before},
			map[string]any{"runner_id": r.ID, "token_last_eight": a.TokenLastEight, "prefix": credtype.Prefix(credtype.KeyRunner) + "_"})
	})
}

// RevokeToken writes the hash of a fresh value returned to nobody, so the runner stops receiving jobs (016 #3). A
// second revoke records again (contract S39 section 2 default).
func RevokeToken(ctx context.Context, doer *user_model.User, r *actions_model.ActionRunner) error {
	if err := mayManage(ctx, doer, r.OwnerID, r.RepoID); err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		a, err := authRow(ctx, doer, r)
		if err != nil {
			return err
		}
		before := a.TokenLastEight
		r.GenerateAndFillToken()
		r.Token = ""
		if err := actions_model.UpdateRunner(ctx, r, "token_hash", "token_salt"); err != nil {
			return err
		}
		a.RevokedUnix = timeutil.TimeStampNow()
		if err := slithub_runner_model.SaveAuth(ctx, a); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRunnerTokenRevoke, auditScope(ctx, r.OwnerID, r.RepoID),
			map[string]any{"runner_id": r.ID, "token_last_eight": before}, map[string]any{"runner_id": r.ID, "revoked": true})
	})
}

// findByAuthToken returns the runner whose authentication token is token, nil when none matches.
func findByAuthToken(ctx context.Context, token string) (*actions_model.ActionRunner, *slithub_runner_model.Auth, error) {
	rows, err := slithub_runner_model.FindAuthByLastEight(ctx, lastEight(token))
	if err != nil {
		return nil, nil, err
	}
	for _, a := range rows {
		if a.RevokedUnix > 0 {
			continue
		}
		r, err := actions_model.GetRunnerByID(ctx, a.RunnerID)
		if errors.Is(err, util.ErrNotExist) {
			continue // orphan row of a runner deleted by upstream
		} else if err != nil {
			return nil, nil, err
		}
		if util.CryptoConstTimeEqual(r.TokenHash, auth_model.HashToken(token, r.TokenSalt)) {
			return r, a, nil
		}
	}
	return nil, nil, nil
}

// RegisterWithAuthToken answers a Register call whose token is a runner authentication token (slrt_), and refuses
// any other token while actions.runner_auth_tokens is on (016 Rule 3). handled is false for a shared registration
// token while the switch is off: the upstream path then registers it as before.
func RegisterWithAuthToken(ctx context.Context, msg *runnerv1.RegisterRequest) (*connect.Response[runnerv1.RegisterResponse], bool, error) {
	if !strings.HasPrefix(msg.Token, credtype.Prefix(credtype.KeyRunner)+"_") {
		if authTokensOnly() {
			return nil, true, connect.NewError(connect.CodePermissionDenied, ErrSharedTokensOff)
		}
		return nil, false, nil
	}
	r, a, err := findByAuthToken(ctx, msg.Token)
	if err != nil {
		log.Error("slithub runner auth lookup: %v", err)
		return nil, true, connect.NewError(connect.CodeInternal, errors.New("can't register runner"))
	}
	if r == nil {
		return nil, true, connect.NewError(connect.CodeUnauthenticated, errAuthTokenNotFound)
	}
	if !slithub_runner_model.RegistrationEnabled(ctx, r.OwnerID, r.RepoID) {
		return nil, true, connect.NewError(connect.CodePermissionDenied, ErrRegistrationDisabled)
	}
	r.Version = msg.Version
	r.AgentLabels = msg.Labels
	r.HasCancellingSupport = slices.Contains(msg.GetCapabilities(), capabilityCancelling)
	err = db.WithTx(ctx, func(ctx context.Context) error {
		if err := actions_model.UpdateRunner(ctx, r, "version", "agent_labels", "has_cancelling_support"); err != nil {
			return err
		}
		a.RegisteredUnix = timeutil.TimeStampNow()
		if err := slithub_runner_model.SaveAuth(ctx, a); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, nil, ActionRunnerRegister, auditScope(ctx, r.OwnerID, r.RepoID), nil, map[string]any{
			"runner_id": r.ID, "name": r.Name, "version": r.Version, "labels": r.AgentLabels, "ephemeral": r.Ephemeral, "auth_token": true,
		})
	})
	if err != nil {
		log.Error("slithub runner register %d: %v", r.ID, err)
		return nil, true, connect.NewError(connect.CodeInternal, errors.New("can't register runner"))
	}
	return connect.NewResponse(&runnerv1.RegisterResponse{Runner: &runnerv1.Runner{
		Id: r.ID, Uuid: r.UUID, Token: msg.Token, Name: r.Name, Version: r.Version, Labels: r.AgentLabels, Ephemeral: r.Ephemeral,
	}}), true, nil
}
