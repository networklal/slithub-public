// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"context"
	"errors"
	"net/http"

	asymkey_model "gitea.dev/models/asymkey"
	"gitea.dev/models/slithub/tokenscope"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
)

// ErrIdPOnly refuses a local sign-in method of a managed user (contract S33 section 4, BR-IAM-03-020).
var ErrIdPOnly = errors.New("idp_only: this account signs in through its identity provider only")

// IdPOnly reports whether a level that manages u turned on the idp_only switch key on its own row (no cascade).
func IdPOnly(ctx context.Context, u *user_model.User, key string) (bool, error) {
	on, _, err := tokenscope.ManagedSwitch(ctx, u, key)
	return on, err
}

// Refused reports whether the switch key is on for u; a failed lookup refuses (fail closed, logged).
func Refused(ctx context.Context, u *user_model.User, key string) bool {
	on, err := IdPOnly(ctx, u, key)
	if err != nil {
		log.Error("idp_only %s of %d: %v", key, u.ID, err)
		return true
	}
	return on
}

// PrivateContext is the part of the private (SSH) request context RefuseServKey writes to.
type PrivateContext interface {
	context.Context
	PrivateUserErrorf(status int, format string, args ...any)
}

// RefuseServKey refuses Git over SSH with a user key of a user whose managing level turned off SSH keys (020 #2,
// extra #7); deploy keys are exempt. It writes the error and returns true.
func RefuseServKey(ctx PrivateContext, key *asymkey_model.PublicKey, u *user_model.User) bool {
	if key == nil || key.Type == asymkey_model.KeyTypeDeploy || u == nil {
		return false
	}
	on, by, err := tokenscope.ManagedSwitch(ctx, u, registry.KeyIdPOnlySSHKeys)
	if err != nil {
		log.Error("idp_only ssh_keys of %d: %v", u.ID, err)
		ctx.PrivateUserErrorf(http.StatusForbidden, "idp_only: rule idp_only.ssh_keys: the account could not be checked")
		return true
	}
	if on {
		ctx.PrivateUserErrorf(http.StatusForbidden, "idp_only: rule idp_only.ssh_keys: SSH keys are disabled for accounts managed by %s", by)
		return true
	}
	return false
}
