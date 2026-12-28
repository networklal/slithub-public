// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldapdn

import (
	"context"
	"errors"
	"strings"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_signin "gitea.dev/services/slithub/signin"

	"xorm.io/builder"
)

// Audit actions of a changed credential binding, recorded by the auth-source actor (contract X13 4.13, R8, D-106).
var (
	ActionDNRebind    = audit_model.Define("user_dn_rebind", "Re-bound {scope} to its directory entry.")
	ActionEmailSwitch = audit_model.Define("user_email_switch", "Switched the primary e-mail of {scope} to the directory e-mail.")
)

// boundCandidates is how many rows a match reads: one more than the single match it accepts.
const boundCandidates = 2

func findOne(ctx context.Context, sourceID int64, cond builder.Cond, what string) (*user_model.User, error) {
	var us []*user_model.User
	if err := db.GetEngine(ctx).Where(builder.Eq{"login_source": sourceID, "type": user_model.UserTypeIndividual}.And(cond)).
		Limit(boundCandidates).Find(&us); err != nil {
		return nil, err
	}
	if len(us) > 1 {
		log.Info("ldapdn: source %d: several accounts match by %s, none is bound", sourceID, what)
		return nil, nil
	}
	if len(us) == 1 {
		return us[0], nil
	}
	return nil, nil
}

// FindBound finds the one account of source sourceID bound to dn (case-insensitive), else the one whose primary
// e-mail is mail; accounts of other sources and local accounts are never matched, several matches give none (D2, D4).
// The e-mail match is returned only when mailOK accepts the account's stored login name (contract X12a 4.7, D-100).
func FindBound(ctx context.Context, sourceID int64, dn, mail string, mailOK func(storedLogin string) bool) (*user_model.User, error) {
	if dn != "" {
		u, err := findOne(ctx, sourceID, builder.Expr("LOWER(login_name) = ?", strings.ToLower(dn)), "DN")
		if u != nil || err != nil {
			return u, err
		}
	}
	if mail != "" {
		u, err := findOne(ctx, sourceID, builder.Expr("LOWER(email) = ?", strings.ToLower(mail)), "e-mail")
		if u == nil || err != nil {
			return u, err
		}
		if mailOK == nil || !mailOK(u.LoginName) {
			log.Info("ldapdn: source %d: e-mail match of user %d refused: stored DN live or mail not unique", sourceID, u.ID)
			return nil, nil
		}
		return u, nil
	}
	return nil, nil
}

// RebindDN writes dn into the login name of u; no write and no log line when dn is empty or equal without regard
// to case (D2).
func RebindDN(ctx context.Context, u *user_model.User, dn string) error {
	if dn == "" || strings.EqualFold(u.LoginName, dn) {
		return nil
	}
	old := u.LoginName
	u.LoginName = dn
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := user_model.UpdateUserCols(ctx, u, "login_name"); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, user_model.NewAuthSourceUser(), ActionDNRebind, audit.ScopeFromUser(u),
			map[string]any{"login_name": old}, map[string]any{"login_name": dn})
	}); err != nil {
		u.LoginName = old
		return err
	}
	log.Info("ldapdn: user %d of source %d re-bound to its directory entry", u.ID, u.LoginSource)
	return nil
}

// SwitchPrimaryEmail makes mail the primary address of u and keeps the old one as an activated secondary address;
// an address of another user answers ErrEmailAlreadyUsed and nothing changes (D3).
func SwitchPrimaryEmail(ctx context.Context, u *user_model.User, mail string) error {
	if mail == "" || strings.EqualFold(u.Email, mail) {
		return nil
	}
	if err := user_model.ValidateEmail(mail); err != nil {
		return err
	}
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		var oldID int64 // the address IDs are recorded, never the address text (X13 4.13)
		if prev, err := user_model.GetPrimaryEmailAddressOfUser(ctx, u.ID); err == nil {
			oldID = prev.ID
		} else if !user_model.IsErrEmailAddressNotExist(err) {
			return err
		}
		ea, err := user_model.GetEmailAddressByEmail(ctx, mail)
		if err != nil && !user_model.IsErrEmailAddressNotExist(err) {
			return err
		}
		switch {
		case ea != nil && ea.UID != u.ID:
			return user_model.ErrEmailAlreadyUsed{Email: mail}
		case ea == nil:
			if ea, err = user_model.InsertEmailAddress(ctx, &user_model.EmailAddress{UID: u.ID, Email: mail, IsActivated: true}); err != nil {
				return err
			}
		case !ea.IsActivated:
			if err := user_model.ActivateEmail(ctx, ea); err != nil {
				return err
			}
		}
		if err := user_model.MakeActiveEmailPrimary(ctx, u.ID, ea.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, user_model.NewAuthSourceUser(), ActionEmailSwitch, audit.ScopeFromUser(u),
			map[string]any{"primary_email_id": oldID}, map[string]any{"primary_email_id": ea.ID})
	}); err != nil {
		return err
	}
	u.Email = mail
	log.Info("ldapdn: user %d of source %d: primary e-mail switched to the directory e-mail", u.ID, u.LoginSource)
	return nil
}

// refuseLocked answers slithub_signin.ErrAccountLocked while u is locked (BR-IAM-01-033, SEC-S35a): branch (i) of
// BindAccount signs in to an account the UserSignIn loop never passed through slithub_signin.Authenticate, so it
// applies the same lock rule; auth.lockout_attempts 0 turns it off as there.
func refuseLocked(ctx context.Context, u *user_model.User) error {
	if registry.Int(registry.KeyAuthLockoutAttempts, registry.Scope{Kind: registry.ScopeInstance}) <= 0 {
		return nil
	}
	lock, err := slithub_signin_model.GetLock(ctx, u.ID)
	if err != nil {
		return err
	}
	if lock != nil && lock.LockedUntilUnix > timeutil.TimeStampNow() {
		log.Info("ldapdn: user %d of source %d is locked, directory sign-in refused", u.ID, u.LoginSource)
		return slithub_signin.ErrAccountLocked
	}
	return nil
}

// releaseRedirect drops the user redirect from the directory user name name to u, left by an earlier rename of u, so
// that name names no account once the entry is bound to u (contract S35 section 4 BR-IAM-02-015 #3: users/{uid} 404).
func releaseRedirect(ctx context.Context, u *user_model.User, name string) error {
	if name == "" || strings.EqualFold(u.Name, name) {
		return nil
	}
	id, err := user_model.LookupUserRedirect(ctx, name)
	if user_model.IsErrUserRedirectNotExist(err) || (err == nil && id != u.ID) {
		return nil
	} else if err != nil {
		return err
	}
	return user_model.DeleteUserRedirect(ctx, name)
}

// BindAccount runs after every directory acceptance (D2). u == nil: the account of the same source bound to dn, else
// with primary e-mail mail, is refused while locked, else re-bound and returned, and a redirect from the directory
// user name name to it is dropped; none or several give nil, nil. u != nil: the login name is re-bound to dn and u is
// returned; the e-mail is never switched at sign-in. mailOK gates the e-mail match (FindBound).
func BindAccount(ctx context.Context, u *user_model.User, sourceID int64, dn, mail, name string, mailOK func(storedLogin string) bool) (*user_model.User, error) {
	if u != nil {
		if err := RebindDN(ctx, u, dn); err != nil {
			log.Error("ldapdn: re-bind of user %d failed: %v", u.ID, err)
			return u, err
		}
		return u, nil
	}
	found, err := FindBound(ctx, sourceID, dn, mail, mailOK)
	if err != nil || found == nil {
		return nil, err
	}
	if err := refuseLocked(ctx, found); err != nil {
		return nil, err
	}
	if err := RebindDN(ctx, found, dn); err != nil {
		log.Error("ldapdn: re-bind of user %d failed: %v", found.ID, err)
		return nil, err
	}
	if err := releaseRedirect(ctx, found, name); err != nil {
		return nil, err
	}
	if err := SwitchPrimaryEmail(ctx, found, mail); err != nil {
		if !errors.As(err, new(user_model.ErrEmailAlreadyUsed)) {
			return nil, err
		}
		log.Info("ldapdn: user %d of source %d: directory e-mail belongs to another account, kept the old one", found.ID, sourceID)
	}
	return found, nil
}
