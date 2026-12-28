// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package signin stores web sessions, sign-in locks and two-factor grace starts, and answers whether the instance
// two-factor requirement applies to a user (contract S4 D1, D5, D6).
package signin

import (
	"context"
	"time"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

func init() {
	db.RegisterModel(new(Session))
	db.RegisterModel(new(SigninLock))
	db.RegisterModel(new(TwofactorGrace))
}

// Session is one signed-in web session (BR-IAM-01-028).
type Session struct {
	ID              int64              `xorm:"pk autoincr"`
	UserID          int64              `xorm:"INDEX NOT NULL"`
	RememberTokenID string             `xorm:"TEXT NOT NULL DEFAULT ''"`
	IP              string             `xorm:"TEXT"`
	UserAgent       string             `xorm:"TEXT"`
	CreatedUnix     timeutil.TimeStamp `xorm:"created INDEX"`
	LastSeenUnix    timeutil.TimeStamp `xorm:"INDEX"`
	SignedInUnix    timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`     // original password sign-in (X4-44, migration 9)
	Passkey         bool               `xorm:"NOT NULL DEFAULT false"` // signed in with a passkey (BR-IAM-01-001, migration 66)
}

func (Session) TableName() string { return "slithub_session" }

// SigninLock counts consecutive failed passwords of an account (BR-IAM-01-033).
type SigninLock struct {
	UserID          int64              `xorm:"pk"`
	Failures        int64              `xorm:"NOT NULL"`
	LockedUntilUnix timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix     timeutil.TimeStamp `xorm:"updated"`
}

func (SigninLock) TableName() string { return "slithub_signin_lock" }

// TwofactorGrace is the start of a user's grace period under the two-factor requirement (BR-IAM-01-024).
type TwofactorGrace struct {
	UserID      int64              `xorm:"pk"`
	StartedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (TwofactorGrace) TableName() string { return "slithub_twofactor_grace" }

var instance = registry.Scope{Kind: registry.ScopeInstance}

// TimeNow is replaced by tests.
var TimeNow = time.Now

// TwoFactorRequired reports whether the instance requirement covers doer (D6).
func TwoFactorRequired(_ context.Context, doer *user_model.User) bool {
	if doer == nil || !doer.IsIndividual() {
		return false
	}
	switch registry.String(registry.KeyAuthTwofactorRequired, instance) {
	case registry.TwofactorAll:
		return true
	case registry.TwofactorAdmins:
		return doer.IsAdmin
	}
	return false
}

// TwoFactorEnforced reports whether the requirement covers doer and the grace has passed (D6).
func TwoFactorEnforced(ctx context.Context, doer *user_model.User) bool {
	if !TwoFactorRequired(ctx, doer) {
		return false
	}
	hours := registry.Int(registry.KeyAuthTwofactorGraceHours, instance)
	if hours <= 0 {
		return true
	}
	now := TimeNow()
	g := &TwofactorGrace{UserID: doer.ID}
	has, err := db.GetEngine(ctx).Get(g)
	if err != nil {
		log.Error("slithub two-factor grace of %d: %v", doer.ID, err)
		return true
	}
	if !has {
		g.StartedUnix = timeutil.TimeStamp(now.Unix())
		if err := db.Insert(ctx, g); err != nil {
			log.Error("slithub two-factor grace insert of %d: %v", doer.ID, err)
		}
	}
	return now.Unix() >= int64(g.StartedUnix)+hours*int64(time.Hour/time.Second)
}

// ResetGrace deletes every grace start, so a requirement turned on again starts a new grace (D6).
func ResetGrace(ctx context.Context) error {
	_, err := db.GetEngine(ctx).Where("user_id > 0").Delete(new(TwofactorGrace))
	return err
}

// DeleteUserRows deletes the rows of userID in the three tables (C2 cleaner signature).
func DeleteUserRows(ctx context.Context, userID int64) (int64, error) {
	var total int64
	for _, bean := range []any{new(Session), new(SigninLock), new(TwofactorGrace)} {
		n, err := db.GetEngine(ctx).Where("user_id = ?", userID).Delete(bean)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// GetLock returns the lock row of userID, nil without one.
func GetLock(ctx context.Context, userID int64) (*SigninLock, error) {
	l := &SigninLock{UserID: userID}
	has, err := db.GetEngine(ctx).Get(l)
	if err != nil || !has {
		return nil, err
	}
	return l, nil
}

// AddFailure counts one failed password of userID atomically (X4-25): an ended lock restarts from 0, the count
// rises only while no lock is set, and the failure that reaches attempts sets the lock until untilUnix. locked is
// true for exactly one caller, the one whose update set the lock.
func AddFailure(ctx context.Context, userID, attempts, nowUnix, untilUnix int64) (locked bool, err error) {
	return CountFailure(ctx, userID, attempts, nowUnix, untilUnix, nil)
}

// CountFailure is AddFailure with onLock, which runs inside the transaction of the update that set the lock; its
// error rolls the failure back (X7-06). It must not run inside a transaction: EnsureLock runs first, outside one,
// because a duplicate-key insert aborts a PostgreSQL transaction.
func CountFailure(ctx context.Context, userID, attempts, nowUnix, untilUnix int64, onLock func(context.Context) error) (locked bool, err error) {
	if err := EnsureLock(ctx, userID); err != nil {
		return false, err
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		locked = false
		e := db.GetEngine(ctx)
		if _, err := e.Exec("UPDATE slithub_signin_lock SET failures = 0, locked_until_unix = 0 WHERE user_id = ? AND locked_until_unix <> 0 AND locked_until_unix <= ?", userID, nowUnix); err != nil {
			return err
		}
		if _, err := e.Exec("UPDATE slithub_signin_lock SET failures = failures + 1 WHERE user_id = ? AND locked_until_unix = 0", userID); err != nil {
			return err
		}
		res, err := e.Exec("UPDATE slithub_signin_lock SET failures = 0, locked_until_unix = ? WHERE user_id = ? AND locked_until_unix = 0 AND failures >= ?", untilUnix, userID, attempts)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n != 1 {
			return err
		}
		locked = true
		if onLock != nil {
			return onLock(ctx)
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return locked, nil
}

// EnsureLock inserts the counter row {user_id, 0, 0} of userID when none exists; a duplicate-key error of a
// parallel insert is ignored once the row is found. Call it outside a transaction: on PostgreSQL a failed insert
// aborts the transaction it runs in.
func EnsureLock(ctx context.Context, userID int64) error {
	e := db.GetEngine(ctx)
	has, err := e.Where("user_id = ?", userID).Exist(new(SigninLock))
	if err != nil || has {
		return err
	}
	if _, err := e.Insert(&SigninLock{UserID: userID}); err != nil {
		if has, _ = e.Where("user_id = ?", userID).Exist(new(SigninLock)); !has {
			return err
		}
	}
	return nil
}

// DeleteLock deletes the lock row of userID.
func DeleteLock(ctx context.Context, userID int64) error {
	_, err := db.GetEngine(ctx).Where("user_id = ?", userID).Delete(new(SigninLock))
	return err
}

// GetSession returns session id, nil without one.
func GetSession(ctx context.Context, id int64) (*Session, error) {
	s := &Session{}
	has, err := db.GetEngine(ctx).ID(id).Get(s)
	if err != nil || !has {
		return nil, err
	}
	return s, nil
}

// InsertSession stores s.
func InsertSession(ctx context.Context, s *Session) error {
	return db.Insert(ctx, s)
}

// RememberSignedIn returns the earliest known sign-in time of userID's sessions restored from remember-me token
// tokenID, 0 without one (X4-44).
func RememberSignedIn(ctx context.Context, userID int64, tokenID string) (timeutil.TimeStamp, error) {
	if tokenID == "" {
		return 0, nil
	}
	var at int64
	_, err := db.GetEngine(ctx).Table("slithub_session").
		Where("user_id = ? AND remember_token_id = ? AND signed_in_unix > 0", userID, tokenID).
		Select("COALESCE(MIN(signed_in_unix), 0)").Get(&at)
	return timeutil.TimeStamp(at), err
}

// TouchSession writes the last activity time of id.
func TouchSession(ctx context.Context, id int64, at timeutil.TimeStamp) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("last_seen_unix").Update(&Session{LastSeenUnix: at})
	return err
}

// UserSessions returns the sessions of userID, newest first.
func UserSessions(ctx context.Context, userID int64) ([]*Session, error) {
	var res []*Session
	return res, db.GetEngine(ctx).Where("user_id = ?", userID).OrderBy("created_unix DESC, id DESC").Find(&res)
}

// DeleteSessions deletes the given sessions and their remember-me tokens.
func DeleteSessions(ctx context.Context, sessions ...*Session) error {
	for _, s := range sessions {
		if _, err := db.GetEngine(ctx).Where("id = ?", s.ID).Delete(new(Session)); err != nil {
			return err
		}
		if s.RememberTokenID != "" {
			if err := auth_model.DeleteAuthTokenByID(ctx, s.RememberTokenID); err != nil {
				return err
			}
		}
	}
	return nil
}

// DeleteUserSessions deletes every session of userID and returns their number.
func DeleteUserSessions(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where(builder.Eq{"user_id": userID}).Delete(new(Session))
}
