// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	gocontext "context"

	auth_model "gitea.dev/models/auth"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	user_model "gitea.dev/models/user"
)

// DoerNeedTwoFactorAuth reports whether doer must enrol a second factor before using the API (BR-IAM-01-024):
// the requirement covers doer and doer has none. Nil, Actions and deploy-key doers never need one.
func DoerNeedTwoFactorAuth(ctx gocontext.Context, doer *user_model.User) (bool, error) {
	if !slithub_signin_model.TwoFactorEnforced(ctx, doer) {
		return false, nil
	}
	if doer == nil || !doer.IsIndividual() { // system doers like Actions tasks or deploy-keys can never enroll 2FA
		return false, nil
	}
	has, err := auth_model.HasTwoFactorOrWebAuthn(ctx, doer.ID)
	if err != nil {
		return false, err
	}
	return !has, nil
}
