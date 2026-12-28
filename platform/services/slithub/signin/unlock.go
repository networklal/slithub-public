// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"context"
	"errors"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_mail "gitea.dev/services/slithub/mail"
	user_service "gitea.dev/services/user"
)

// ErrNotLocked refuses the unlock of an account without an active lock (S13 Q1).
var ErrNotLocked = errors.New("account is not locked")

// ErrNothingToRestore refuses a restore of an account without a second factor or a lock (S13 Reading e Default).
var ErrNothingToRestore = errors.New("account has no second factor and no lock")

var (
	// ActionAccountUnlock is recorded when an administrator unlocks an account (A-45).
	ActionAccountUnlock = audit_model.Define("account_unlock", "Unlocked an account locked after failed sign-in attempts.")
	// ActionEmailRelease is recorded when an administrator releases an address of an account (BR-IAM-01-018).
	ActionEmailRelease = audit_model.Define("email_release", "Released an email address from an account.")
)

const tplAccountRestored = "mail/slithub/account_restored"

func lockText(l *slithub_signin_model.SigninLock, now time.Time) string {
	if l == nil || int64(l.LockedUntilUnix) <= now.Unix() {
		return ""
	}
	return time.Unix(int64(l.LockedUntilUnix), 0).UTC().Format(time.RFC3339)
}

func mailRestored(ctx context.Context, u *user_model.User, kind string) {
	if err := slithub_mail.SendUser(ctx, u, tplAccountRestored, "slithub.mail.account_restored",
		map[string]any{"Kind": kind, "DisplayName": u.DisplayName()}); err != nil {
		log.Error("slithub account_restored mail of user %d: %v", u.ID, err)
	}
}

// LockedUntil reports the end of u's active sign-in lock.
func LockedUntil(ctx context.Context, u *user_model.User) (until time.Time, locked bool, err error) {
	l, err := slithub_signin_model.GetLock(ctx, u.ID)
	if err != nil || l == nil || int64(l.LockedUntilUnix) <= timeNow().Unix() {
		return time.Time{}, false, err
	}
	return time.Unix(int64(l.LockedUntilUnix), 0), true, nil
}

// Unlock deletes u's active sign-in lock, records account_unlock and mails u (A-45, S13 4.5).
func Unlock(ctx context.Context, doer, u *user_model.User) error {
	if doer == nil || !doer.IsAdmin {
		return util.ErrPermissionDenied
	}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		l, err := slithub_signin_model.GetLock(ctx, u.ID)
		if err != nil {
			return err
		}
		until := lockText(l, timeNow())
		if until == "" {
			return ErrNotLocked
		}
		if err := slithub_signin_model.DeleteLock(ctx, u.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionAccountUnlock, audit.ScopeFromUser(u),
			map[string]any{"failures": l.Failures, "locked_until": until},
			map[string]any{"failures": 0, "locked_until": ""})
	})
	if err != nil {
		return err
	}
	mailRestored(ctx, u, "unlock")
	return nil
}

// RestoreAccess removes every TOTP and WebAuthn factor of u and its sign-in lock in one transaction with one
// user:twofactor:disable event, then mails u (BR-IAM-01-018 #1 to #3). restored is false when there was nothing.
func RestoreAccess(ctx context.Context, doer, u *user_model.User) (restored bool, err error) {
	if doer == nil || !doer.IsAdmin {
		return false, util.ErrPermissionDenied
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		totp, webAuthn, err := auth_model.DisableTwoFactor(ctx, u.ID)
		if err != nil {
			return err
		}
		l, err := slithub_signin_model.GetLock(ctx, u.ID)
		if err != nil {
			return err
		}
		until := lockText(l, timeNow())
		if l != nil && until != "" { // a counter-only row stays: no reset without the disable event (X10-18)
			if err := slithub_signin_model.DeleteLock(ctx, u.ID); err != nil {
				return err
			}
		}
		if totp == 0 && webAuthn == 0 && until == "" {
			return nil
		}
		restored = true
		return slithub_audit.RecordTx(ctx, doer, audit_model.UserTwoFactorDisable, audit.ScopeFromUser(u),
			map[string]any{"totp": totp, "webauthn": webAuthn, "locked_until": until},
			map[string]any{"totp": 0, "webauthn": 0, "locked_until": ""})
	})
	if err != nil || !restored {
		return false, err
	}
	mailRestored(ctx, u, "restore")
	return true, nil
}

// ReleaseEmail frees address from u: a secondary address is deleted, the primary one is replaced by u's no-reply
// placeholder (BR-IAM-01-018 Requirement, S13 Q5). It records email_release.
func ReleaseEmail(ctx context.Context, doer, u *user_model.User, address string) error {
	if doer == nil || !doer.IsAdmin {
		return util.ErrPermissionDenied
	}
	if strings.EqualFold(address, u.GetPlaceholderEmail()) {
		return util.NewInvalidArgumentErrorf("rule email_release: the placeholder address cannot be released")
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		e, err := user_model.GetEmailAddressByEmail(ctx, address)
		if errors.Is(err, util.ErrNotExist) || (err == nil && e.UID != u.ID) {
			return util.NewNotExistErrorf("email address does not exist on this account")
		} else if err != nil {
			return err
		}
		if e.IsPrimary {
			err = user_service.ReplacePrimaryEmailAddress(ctx, u, u.GetPlaceholderEmail())
		} else {
			err = user_service.DeleteEmailAddresses(ctx, u, []string{e.Email})
		}
		if err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionEmailRelease, audit.ScopeFromUser(u),
			map[string]any{"email": e.Email, "primary": e.IsPrimary}, map[string]any{"primary_email": u.Email})
	})
}
