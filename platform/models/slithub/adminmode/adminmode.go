// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package adminmode stores block messages, the administrator mode of each administrator and the administrator
// sessions (contract S36 section 3, BR-IAM-06-010, BR-IAM-06-018).
package adminmode

import (
	"context"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/setting"
)

// SessionLifetime is the fixed length of an administrator session: 018 rule 1 says "fixed", so no operator sets
// it (A-50, contract S36 D2). A session is open while now - started < SessionLifetime (D3).
const SessionLifetime = 6 * time.Hour

// MaxBlockMessage mirrors the column width varchar(500) (A-50, D2).
const MaxBlockMessage = 500

// BlockMessage is a row of slithub_block_message.
type BlockMessage struct {
	UserID      int64  `xorm:"pk"`
	Message     string `xorm:"VARCHAR(500) NOT NULL DEFAULT ''"`
	SetBy       int64  `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (BlockMessage) TableName() string { return "slithub_block_message" }

// AdminMode is a row of slithub_admin_mode.
type AdminMode struct {
	UserID      int64 `xorm:"pk"`
	Enabled     bool  `xorm:"NOT NULL DEFAULT false"`
	UpdatedUnix int64 `xorm:"NOT NULL DEFAULT 0"`
}

func (AdminMode) TableName() string { return "slithub_admin_mode" }

// AdminSession is a row of slithub_admin_session; SessionID is the slithub_session.id of the web session.
type AdminSession struct {
	ID          int64 `xorm:"pk autoincr"`
	UserID      int64 `xorm:"INDEX NOT NULL"`
	SessionID   int64 `xorm:"UNIQUE NOT NULL"`
	StartedUnix int64 `xorm:"NOT NULL"`
}

func (AdminSession) TableName() string { return "slithub_admin_session" }

func init() {
	db.RegisterModel(new(BlockMessage))
	db.RegisterModel(new(AdminMode))
	db.RegisterModel(new(AdminSession))
	erasure.RegisterCleaner("slithub_admin_mode", DeleteUserRows)
	erasure.RegisterActorColumn("slithub_block_message", "set_by")
}

// DeleteUserRows deletes the rows of uid in the three tables (erasure, A-99).
func DeleteUserRows(ctx context.Context, uid int64) (int64, error) {
	var n int64
	for _, bean := range []any{new(BlockMessage), new(AdminMode), new(AdminSession)} {
		c, err := db.GetEngine(ctx).Where("user_id = ?", uid).Delete(bean)
		if err != nil {
			return n, err
		}
		n += c
	}
	return n, nil
}

// GetBlockMessage returns the block message of uid or "".
func GetBlockMessage(ctx context.Context, uid int64) (string, error) {
	var m BlockMessage
	has, err := db.GetEngine(ctx).Where("user_id = ?", uid).Get(&m)
	if err != nil || !has {
		return "", err
	}
	return m.Message, nil
}

// SetBlockMessageRow stores msg for uid; an empty msg deletes the row.
func SetBlockMessageRow(ctx context.Context, uid, setBy int64, msg string) error {
	e := db.GetEngine(ctx)
	if msg == "" {
		_, err := e.Where("user_id = ?", uid).Delete(new(BlockMessage))
		return err
	}
	row := &BlockMessage{UserID: uid, Message: msg, SetBy: setBy, UpdatedUnix: time.Now().Unix()}
	n, err := e.Where("user_id = ?", uid).Cols("message", "set_by", "updated_unix").Update(row)
	if err != nil || n > 0 {
		return err
	}
	_, err = e.Insert(row)
	return err
}

// ModeEnabled reports whether uid has administrator mode on.
func ModeEnabled(ctx context.Context, uid int64) (bool, error) {
	return db.GetEngine(ctx).Where("user_id = ? AND enabled = ?", uid, true).Exist(new(AdminMode))
}

// SetModeRow stores the mode of uid.
func SetModeRow(ctx context.Context, uid int64, enabled bool) error {
	e := db.GetEngine(ctx)
	row := &AdminMode{UserID: uid, Enabled: enabled, UpdatedUnix: time.Now().Unix()}
	n, err := e.Where("user_id = ?", uid).Cols("enabled", "updated_unix").Update(row)
	if err != nil || n > 0 {
		return err
	}
	has, err := e.Where("user_id = ?", uid).Exist(new(AdminMode))
	if err != nil || has {
		return err
	}
	_, err = e.Insert(row)
	return err
}

// SessionStart returns the start of the administrator session of uid bound to sessionID.
func SessionStart(ctx context.Context, uid, sessionID int64) (int64, bool, error) {
	var s AdminSession
	has, err := db.GetEngine(ctx).Where("user_id = ? AND session_id = ?", uid, sessionID).Get(&s)
	return s.StartedUnix, has, err
}

// IsOpen reports whether a session started at started is open at now (strict, D3).
func IsOpen(started int64, now time.Time) bool {
	return now.Unix()-started < int64(SessionLifetime/time.Second)
}

// LockUser takes the A-102 row lock on the user row of uid until the transaction ends (contract X13 4.4, 4.21);
// SQLite has one writer per database and no FOR UPDATE, so nothing is locked there.
func LockUser(ctx context.Context, uid int64) error {
	sess := db.GetEngine(ctx).Table("user").Cols("id").Where("id = ?", uid)
	if !setting.Database.Type.IsSQLite3() {
		sess = sess.ForUpdate()
	}
	_, err := sess.Get(new(int64))
	return err
}

// OpenSession deletes the expired rows of uid and the row of sessionID, then inserts a session started at now; the
// user row lock serializes two openings of one session (contract X13 4.21).
func OpenSession(ctx context.Context, uid, sessionID int64, now time.Time) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := LockUser(ctx, uid); err != nil {
			return err
		}
		e := db.GetEngine(ctx)
		if _, err := e.Where("user_id = ? AND started_unix <= ?", uid, now.Add(-SessionLifetime).Unix()).Delete(new(AdminSession)); err != nil {
			return err
		}
		if _, err := e.Where("session_id = ?", sessionID).Delete(new(AdminSession)); err != nil {
			return err
		}
		_, err := e.Insert(&AdminSession{UserID: uid, SessionID: sessionID, StartedUnix: now.Unix()})
		return err
	})
}

// DeleteSessions deletes every administrator session of uid.
func DeleteSessions(ctx context.Context, uid int64) error {
	_, err := db.GetEngine(ctx).Where("user_id = ?", uid).Delete(new(AdminSession))
	return err
}
