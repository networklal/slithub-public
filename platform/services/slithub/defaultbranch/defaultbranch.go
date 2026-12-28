// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package defaultbranch resolves the initial default branch name of new repositories (contract W18-REPO03b D3 to D5,
// BR-REPO-03-011).
package defaultbranch

import (
	"context"
	"errors"
	"fmt"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

const userKey = "slithub.default_branch"

// ActionUserSet records a change of a user's own value.
var ActionUserSet = audit_model.Define("user_default_branch_set", "Set the default branch name of a user's new repositories.")

var instance = registry.Scope{Kind: registry.ScopeInstance}

// ErrEnforced refuses a repository created with another default branch than the enforced one.
type ErrEnforced struct{ Name string }

func (e *ErrEnforced) Error() string {
	return fmt.Sprintf("default_branch: rule enforced: new repositories start with %q", e.Name)
}

func (e *ErrEnforced) Unwrap() error { return util.ErrUnprocessableContent }

// IsErrEnforced reports whether err is or wraps an ErrEnforced.
func IsErrEnforced(err error) bool {
	var e *ErrEnforced
	return errors.As(err, &e)
}

// Instance returns the instance value and whether the administrator enforces it.
func Instance() (string, bool) {
	eff := registry.Resolve(registry.KeyRepoDefaultBranch, instance)
	name, _ := eff.Value.(string)
	return name, eff.LockedAt == registry.ScopeInstance
}

// UserValue returns the user's own value, "" when unset.
func UserValue(ctx context.Context, userID int64) (string, error) {
	return user_model.GetUserSetting(ctx, userID, userKey)
}

// For returns the default branch name of a new repository of owner and whether it is enforced. A group uses its own
// row only, so a subgroup never inherits its parent's (Rule 2); a user's value counts for the user's own repositories.
func For(ctx context.Context, owner *user_model.User) (string, bool, error) {
	name, enforced := Instance()
	switch {
	case enforced:
	case owner.IsOrganization():
		name = registry.String(registry.KeyRepoDefaultBranch, registry.Scope{Kind: registry.ScopeOrg, ID: owner.ID, OrgID: owner.ID})
	default:
		own, err := UserValue(ctx, owner.ID)
		if err != nil {
			return "", false, err
		}
		if own != "" {
			name = own
		}
	}
	return name, enforced, nil
}

// SetUserValue stores the doer's own value; "" removes it.
func SetUserValue(ctx context.Context, doer *user_model.User, value string) error {
	if value != "" {
		if err := registry.CheckBranchName(value); err != nil {
			return util.ErrorWrap(util.ErrUnprocessableContent, "value: %s", err.Error())
		}
	}
	if _, enforced := Instance(); enforced {
		return util.ErrorWrap(util.ErrAlreadyExist, "value: rule locked: %s is locked at instance scope", registry.KeyRepoDefaultBranch)
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		before, err := UserValue(ctx, doer.ID)
		if err != nil || before == value {
			return err
		}
		if value == "" {
			err = user_model.DeleteUserSetting(ctx, doer.ID, userKey)
		} else {
			err = user_model.SetUserSetting(ctx, doer.ID, userKey, value)
		}
		if err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionUserSet, audit.ScopeFromUser(doer),
			map[string]any{"value": before}, map[string]any{"value": value})
	})
}
