// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// ErrTwoFactorRequired refuses disabling two-factor under the instance requirement (BR-IAM-01-023 #1).
var ErrTwoFactorRequired = util.NewPermissionDeniedErrorf("two-factor authentication is required for this account: rule auth.twofactor_required")

// DisableTwoFactor removes the doer's authenticator and every security key after a password or code proof (S4 D7).
// A wrong proof is (false, nil).
func DisableTwoFactor(ctx context.Context, doer *user_model.User, password, passcode string) (bool, error) {
	if slithub_signin_model.TwoFactorRequired(ctx, doer) {
		return false, ErrTwoFactorRequired
	}
	ok, err := Confirm(ctx, doer, password, passcode)
	if err != nil || !ok {
		return false, err
	}
	return true, db.WithTx(ctx, func(ctx context.Context) error {
		totp, webauthn, err := auth_model.DisableTwoFactor(ctx, doer.ID)
		if err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, audit_model.UserTwoFactorDisable, audit.ScopeFromUser(doer),
			map[string]any{"totp": totp, "webauthn": webauthn}, nil)
	})
}

// ErrLastFactorRequired refuses removing the last second factor under the instance requirement (X4-23).
var ErrLastFactorRequired = util.NewPermissionDeniedErrorf("the last second factor cannot be removed while two-factor authentication is required: rule auth.twofactor_required")

// lastFactor reports whether the doer has no authenticator app and exactly one security key.
func lastFactor(ctx context.Context, doer *user_model.User) (bool, error) {
	totp, err := auth_model.HasTwoFactorByUID(ctx, doer.ID)
	if err != nil || totp {
		return false, err
	}
	creds, err := auth_model.GetWebAuthnCredentialsByUID(ctx, doer.ID)
	return len(creds) == 1, err
}

// DeleteWebAuthnCredential removes one of the doer's security keys after the proof of DisableTwoFactor (X4-23,
// BR-IAM-01-023): another user's or an unknown key is util.ErrNotExist; the last second factor under the requirement
// is ErrLastFactorRequired before any proof; a wrong proof is (false, nil).
// shortcut: the user row is locked first, so parallel removals of the last two keys serialise (A-102)
func DeleteWebAuthnCredential(ctx context.Context, doer *user_model.User, id int64, password, passcode string) (bool, error) {
	cred, err := auth_model.GetWebAuthnCredentialByID(ctx, id)
	if auth_model.IsErrWebAuthnCredentialNotExist(err) || (err == nil && cred.UserID != doer.ID) {
		return false, util.NewNotExistErrorf("security key %d does not exist", id)
	} else if err != nil {
		return false, err
	}
	last, err := lastFactor(ctx, doer)
	if err != nil {
		return false, err
	}
	if last && slithub_signin_model.TwoFactorRequired(ctx, doer) {
		return false, ErrLastFactorRequired
	}
	ok, err := Confirm(ctx, doer, password, passcode)
	if err != nil || !ok {
		return false, err
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		sess := db.GetEngine(ctx).Table("user").Cols("id").Where("id = ?", doer.ID)
		if !setting.Database.Type.IsSQLite3() { // SQLite has one writer per database and no FOR UPDATE
			sess = sess.ForUpdate()
		}
		if _, err := sess.Get(new(int64)); err != nil {
			return err
		}
		last, err := lastFactor(ctx, doer)
		if err != nil {
			return err
		}
		if last && slithub_signin_model.TwoFactorRequired(ctx, doer) {
			return ErrLastFactorRequired
		}
		if _, err := auth_model.DeleteCredential(ctx, cred.ID, doer.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, audit_model.UserWebAuthRemove, audit.ScopeFromUser(doer),
			map[string]any{"credential": cred.Name, "last_factor": last}, nil)
	})
	return err == nil, err
}
