// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"context"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	slithub_recovery_model "gitea.dev/models/slithub/recovery"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_mail "gitea.dev/services/slithub/mail"
)

// ErrAccountLocked refuses a password check of a locked account (D3).
var ErrAccountLocked = util.NewPermissionDeniedErrorf("account temporarily locked after too many failed sign-in attempts")

// ActionAccountLock is recorded when failed passwords lock an account (D10).
var ActionAccountLock = audit_model.Define("account_lock", "Locked an account after repeated failed sign-in attempts.")

// Authenticate runs check unless u is locked and counts its failures (D3): failure number auth.lockout_attempts
// locks u for auth.lockout_minutes; a success deletes the counter. auth.lockout_attempts 0 turns it off.
func Authenticate(ctx context.Context, check func(context.Context, *user_model.User, string, string) (*user_model.User, error),
	u *user_model.User, login, password string,
) (*user_model.User, error) {
	if slithub_recovery_model.IsSetupUser(ctx, u.ID) { // slithub: BR-IAM-03-023
		return check(ctx, u, login, password) // slithub: BR-IAM-03-023
	} // slithub: BR-IAM-03-023
	attempts := registry.Int(registry.KeyAuthLockoutAttempts, instance)
	if attempts <= 0 {
		return check(ctx, u, login, password)
	}
	lock, err := slithub_signin_model.GetLock(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	now := timeNow()
	if lock != nil && int64(lock.LockedUntilUnix) > now.Unix() {
		return nil, ErrAccountLocked
	}
	res, checkErr := check(ctx, u, login, password)
	if checkErr == nil {
		if lock != nil {
			if err := slithub_signin_model.DeleteLock(ctx, u.ID); err != nil {
				log.Error("slithub sign-in lock delete of %d: %v", u.ID, err)
			}
		}
		return res, nil
	}
	if err := countFailure(ctx, u, attempts, now); err != nil {
		log.Error("slithub sign-in failure count of %d: %v", u.ID, err)
	}
	return nil, checkErr
}

// BoundAccountFinder is a source configuration that can name the local account bound to a directory user name before
// the password check (contract X13 4.11): the LDAP source looks the entry up and returns the account bound to its DN.
type BoundAccountFinder interface {
	SlithubBoundAccount(ctx context.Context, name string) (*user_model.User, error)
}

// AuthenticateSource is the password check of source for a name that names no local account (the UserSignIn source
// loop): a failure counts against the account the source binds to that name, even after a rename, and a locked
// account is refused (BR-IAM-01-033, SEC-X13a). Without a finder, without a bound account or with the lockout off it
// is the plain check; a database error of the finder refuses.
func AuthenticateSource(ctx context.Context, source *auth_model.Source,
	check func(context.Context, *user_model.User, string, string) (*user_model.User, error), login, password string,
) (*user_model.User, error) {
	finder, ok := source.Cfg.(BoundAccountFinder)
	if !ok || registry.Int(registry.KeyAuthLockoutAttempts, instance) <= 0 {
		return check(ctx, nil, login, password)
	}
	account, err := finder.SlithubBoundAccount(ctx, login)
	if err != nil {
		return nil, err
	}
	if account == nil {
		return check(ctx, nil, login, password)
	}
	return Authenticate(ctx, func(ctx context.Context, _ *user_model.User, l, p string) (*user_model.User, error) {
		return check(ctx, nil, l, p)
	}, account, login, password)
}

// countFailure counts one failure atomically; the one caller whose failure sets the lock records it in the same
// transaction (X4-25, X7-06) and mails the owner after the commit (A-42).
func countFailure(ctx context.Context, u *user_model.User, attempts int64, now time.Time) error {
	until := now.Add(time.Duration(registry.Int(registry.KeyAuthLockoutMinutes, instance)) * time.Minute)
	untilText := until.UTC().Format(time.RFC3339)
	locked, err := slithub_signin_model.CountFailure(ctx, u.ID, attempts, now.Unix(), until.Unix(), func(ctx context.Context) error {
		return slithub_audit.RecordTx(ctx, user_model.NewGhostUser(), ActionAccountLock, audit.ScopeFromUser(u), nil,
			map[string]any{"user_id": u.ID, "until": untilText})
	})
	if err == nil && locked {
		if err := slithub_mail.SendUser(ctx, u, "mail/slithub/account_locked", "slithub.mail.account_locked",
			map[string]any{"DisplayName": u.DisplayName(), "Until": untilText}); err != nil {
			log.Error("slithub account_locked mail of user %d: %v", u.ID, err)
		}
	}
	return err
}
