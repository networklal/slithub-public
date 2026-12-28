// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package share

import (
	"context"
	"crypto/sha256"
	"encoding/hex"

	"gitea.dev/models/db"

	"xorm.io/builder"
)

// Values of Invitation.Signup: what the invitation does for a closed sign-up (BR-IAM-02-001, contract W19-IAM02).
const (
	SignupNone = 0 // opens no sign-up, also every row from before the column
	SignupOpen = 1 // may create one account
	SignupUsed = 2
)

// Invitation is a pending e-mail invitation: the side row of an upstream team_invite (team kind) or a project
// invitation with its own hashed token (repo kind).
type Invitation struct {
	ID                int64   `xorm:"pk autoincr"`
	Kind              string  `xorm:"VARCHAR(8) NOT NULL"`
	TeamInviteID      int64   `xorm:"INDEX"`
	TeamID            int64   `xorm:"NOT NULL DEFAULT 0"`
	RepoID            int64   `xorm:"NOT NULL DEFAULT 0"`
	OrgID             int64   `xorm:"INDEX NOT NULL DEFAULT 0"`
	Email             string  `xorm:"VARCHAR(255) NOT NULL"`
	Role              string  `xorm:"VARCHAR(64) NOT NULL DEFAULT ''"`
	RoleID            int64   `xorm:"NOT NULL DEFAULT 0"`
	TokenHash         *string `xorm:"VARCHAR(64) NULL INDEX"`
	AccessExpiresUnix int64   `xorm:"NOT NULL DEFAULT 0"`
	InviterID         int64   `xorm:"NOT NULL DEFAULT 0"`
	RemindersSent     int     `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix       int64   `xorm:"INDEX NOT NULL DEFAULT 0"`
	Signup            int     `xorm:"NOT NULL DEFAULT 0"`
}

// TableName is the slithub table.
func (Invitation) TableName() string { return "slithub_invitation" }

// HashToken is the stored form of a project invitation token.
func HashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// GetInvitationByID returns one invitation, nil when none.
func GetInvitationByID(ctx context.Context, id int64) (*Invitation, error) {
	inv := new(Invitation)
	has, err := db.GetEngine(ctx).ID(id).Get(inv)
	if err != nil || !has {
		return nil, err
	}
	return inv, nil
}

// GetByTeamInvite returns the side row of an upstream team invitation, nil when none.
func GetByTeamInvite(ctx context.Context, teamInviteID int64) (*Invitation, error) {
	inv := new(Invitation)
	has, err := db.GetEngine(ctx).Where("kind = ? AND team_invite_id = ?", KindTeam, teamInviteID).Get(inv)
	if err != nil || !has {
		return nil, err
	}
	return inv, nil
}

// GetByToken returns the project invitation of a token, nil when none.
func GetByToken(ctx context.Context, token string) (*Invitation, error) {
	if token == "" {
		return nil, nil
	}
	inv := new(Invitation)
	has, err := db.GetEngine(ctx).Where("kind = ? AND token_hash = ?", KindRepo, HashToken(token)).Get(inv)
	if err != nil || !has {
		return nil, err
	}
	return inv, nil
}

// ListInvitations lists the invitations matching cond, oldest first, with the total.
func ListInvitations(ctx context.Context, cond builder.Cond, opts db.ListOptions) ([]*Invitation, int64, error) {
	rows := make([]*Invitation, 0)
	sess := db.GetEngine(ctx).Where(cond).OrderBy("id")
	if !opts.IsListAll() {
		skip, take := opts.GetSkipTake()
		sess = sess.Limit(take, skip)
	}
	total, err := sess.FindAndCount(&rows)
	return rows, total, err
}

// CountInvitations counts the invitations matching cond.
func CountInvitations(ctx context.Context, cond builder.Cond) (int64, error) {
	return db.GetEngine(ctx).Where(cond).Count(new(Invitation))
}

// InvitationsAfter is one batch of invitations with an ID above afterID.
func InvitationsAfter(ctx context.Context, afterID int64, limit int) ([]*Invitation, error) {
	rows := make([]*Invitation, 0, limit)
	return rows, db.GetEngine(ctx).Where("id > ?", afterID).OrderBy("id").Limit(limit).Find(&rows)
}

// DeleteInvitation removes one invitation row.
func DeleteInvitation(ctx context.Context, id int64) error {
	_, err := db.GetEngine(ctx).ID(id).Delete(new(Invitation))
	return err
}

// ClaimSignup marks the invitation as used for one sign-up; true only when this call changed the row.
func ClaimSignup(ctx context.Context, id int64) (bool, error) {
	n, err := db.GetEngine(ctx).Where("id = ? AND signup = ?", id, SignupOpen).Cols("signup").Update(&Invitation{Signup: SignupUsed})
	return n == 1, err
}

// UpdateReminder stores the reminder count and, for a project row, the new token hash.
func UpdateReminder(ctx context.Context, inv *Invitation) error {
	_, err := db.GetEngine(ctx).ID(inv.ID).Cols("reminders_sent", "token_hash").Update(inv)
	return err
}
