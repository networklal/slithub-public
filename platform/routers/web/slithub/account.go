// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"

	"gitea.dev/modules/log"
	"gitea.dev/services/context"
	slithub_auth "gitea.dev/services/slithub/auth"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
	slithub_signin "gitea.dev/services/slithub/signin"
)

// RespondSignInRefusal answers the account deletion form for a locked or federated account with a JSON error
// (X4-10, BR-IAM-01-033 #2) and reports true; other errors are left to the caller.
func RespondSignInRefusal(ctx *context.Context, err error) bool {
	switch {
	case errors.Is(err, slithub_signin.ErrAccountLocked):
		ctx.JSONError(ctx.Tr("slithub.auth.account_locked"))
	case errors.Is(err, slithub_signin.ErrFederatedPassword):
		ctx.JSONError(ctx.Tr("form.enterred_invalid_password"))
	default:
		return false
	}
	return true
}

// OldPasswordValid checks the current password of the password form under the lockout and the signin bucket (X4-26):
// a wrong password counts toward both, and a locked account or an empty bucket answers false (A-42).
func OldPasswordValid(ctx *context.Context, password string) bool {
	ok, err := WithSignInLimit(ctx, func() (bool, error) {
		return slithub_auth.Confirm(ctx, ctx.Doer, password, "")
	})
	var re *slithub_ratelimit.RefusedError
	if err != nil && !errors.As(err, &re) {
		log.Error("slithub old password check of %d: %v", ctx.Doer.ID, err)
	}
	return ok && err == nil
}
