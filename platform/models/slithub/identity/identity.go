// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package identity stores cap-held sign-ups, Git sessions and deleted bot addresses, and holds the read-only
// provider-control and ghost lookups that upstream services call (contract S1 D1).
package identity

import (
	"context"
	"strings"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
)

func init() {
	db.RegisterModel(new(PendingSignup))
	db.RegisterModel(new(GitSession))
	db.RegisterModel(new(DeletedBotEmail))
}

// PendingSignup marks a sign-up held back by the user cap (BR-ADMIN-01-012).
type PendingSignup struct {
	UserID   int64              `xorm:"pk"`
	HeldUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (PendingSignup) TableName() string { return "slithub_pending_signup" }

// GitSession is the time of a user's last two-factor verification for Git over SSH (BR-ADMIN-01-020).
type GitSession struct {
	UserID       int64              `xorm:"pk"`
	VerifiedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (GitSession) TableName() string { return "slithub_git_session" }

// DeletedBotEmail keeps an address of a deleted bot so its commits map to Ghost (BR-ADMIN-01-021).
type DeletedBotEmail struct {
	ID          int64              `xorm:"pk autoincr"`
	LowerEmail  string             `xorm:"VARCHAR(255) NOT NULL UNIQUE"`
	UserID      int64              `xorm:"NOT NULL"`
	DeletedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (DeletedBotEmail) TableName() string { return "slithub_deleted_bot_email" }

// HoldSignup records u as held back by the cap.
func HoldSignup(ctx context.Context, userID int64) error {
	return db.Insert(ctx, &PendingSignup{UserID: userID, HeldUnix: timeutil.TimeStampNow()})
}

// HeldSignups returns the IDs of held users that are still inactive and may sign in.
func HeldSignups(ctx context.Context) ([]int64, error) {
	var ids []int64
	err := db.GetEngine(ctx).Table("slithub_pending_signup").
		Join("INNER", "`user`", "`user`.id = slithub_pending_signup.user_id").
		Where("`user`.is_active = ? AND `user`.prohibit_login = ?", false, false).
		Cols("slithub_pending_signup.user_id").Find(&ids)
	return ids, err
}

// ClearHeldSignups deletes every hold.
func ClearHeldSignups(ctx context.Context) error {
	_, err := db.GetEngine(ctx).Where("user_id > 0").Delete(new(PendingSignup))
	return err
}

// EndHold deletes u's hold when its active flag changes to active.
func EndHold(ctx context.Context, u *user_model.User, active bool) error {
	if active == u.IsActive {
		return nil
	}
	_, err := db.GetEngine(ctx).Where("user_id = ?", u.ID).Delete(new(PendingSignup))
	return err
}

// GetGitSession returns the user's Git session row, nil when there is none.
func GetGitSession(ctx context.Context, userID int64) (*GitSession, error) {
	row := &GitSession{}
	has, err := db.GetEngine(ctx).Where("user_id = ?", userID).Get(row)
	if err != nil || !has {
		return nil, err
	}
	return row, nil
}

// TouchGitSession starts the user's Git session now.
func TouchGitSession(ctx context.Context, userID int64) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		now := timeutil.TimeStampNow()
		n, err := db.GetEngine(ctx).Where("user_id = ?", userID).Cols("verified_unix").Update(&GitSession{VerifiedUnix: now})
		if err != nil || n > 0 {
			return err
		}
		return db.Insert(ctx, &GitSession{UserID: userID, VerifiedUnix: now})
	})
}

// RememberDeletedBot stores the addresses of a bot that is being deleted; no-op for other users.
func RememberDeletedBot(ctx context.Context, u *user_model.User) error {
	if u.Type != user_model.UserTypeBot {
		return nil
	}
	emails, err := user_model.GetEmailAddresses(ctx, u.ID)
	if err != nil {
		return err
	}
	addrs := []string{u.Email, u.GetPlaceholderEmail()}
	for _, e := range emails {
		addrs = append(addrs, e.Email)
	}
	for _, a := range addrs {
		lower := strings.ToLower(strings.TrimSpace(a))
		if lower == "" {
			continue
		}
		has, err := db.GetEngine(ctx).Where("lower_email = ?", lower).Exist(new(DeletedBotEmail))
		if err != nil {
			return err
		}
		if has {
			continue
		}
		if err := db.Insert(ctx, &DeletedBotEmail{LowerEmail: lower, UserID: u.ID, DeletedUnix: timeutil.TimeStampNow()}); err != nil {
			return err
		}
	}
	return nil
}

// GhostForEmail maps a commit address with no user to Ghost when it belonged to a deleted bot; else it returns
// its inputs.
func GhostForEmail(ctx context.Context, email string, u *user_model.User, err error) (*user_model.User, error) {
	if err == nil || !user_model.IsErrUserNotExist(err) || email == "" {
		return u, err
	}
	has, e := db.GetEngine(ctx).Where("lower_email = ?", strings.ToLower(email)).Exist(new(DeletedBotEmail))
	if e != nil || !has {
		return u, err
	}
	return user_model.NewGhostUser(), nil
}

type sourceRow struct {
	Type auth_model.Type
	Name string
	Cfg  string `xorm:"TEXT"`
}

// CheckAdminChange refuses a manual change of is_admin for a user whose sign-in source decides administrator
// rights (LDAP AdminFilter, OAuth2 AdminGroup); the sync at sign-in passes (BR-ADMIN-01-030).
func CheckAdminChange(ctx context.Context, u *user_model.User, admin, fromSync bool) error {
	if fromSync || admin == u.IsAdmin || u.LoginSource == 0 {
		return nil
	}
	src := &sourceRow{}
	has, err := db.GetEngine(ctx).Table("login_source").Where("id = ?", u.LoginSource).Cols("type", "name", "cfg").Get(src)
	if err != nil || !has {
		return err
	}
	if src.Type != auth_model.LDAP && src.Type != auth_model.DLDAP && src.Type != auth_model.OAuth2 {
		return nil
	}
	var cfg struct{ AdminFilter, AdminGroup string }
	if err := json.UnmarshalHandleDoubleEncode([]byte(src.Cfg), &cfg); err != nil {
		return err
	}
	if cfg.AdminFilter == "" && cfg.AdminGroup == "" {
		return nil
	}
	return util.ErrorWrap(util.ErrPermissionDenied, "admin: rule provider_controlled: administrator rights of %s are set by sign-in source %s", u.Name, src.Name)
}

// ProviderSourceName is the name of u's sign-in source, "" for a local user.
func ProviderSourceName(ctx context.Context, u *user_model.User) (string, error) {
	if u.LoginSource == 0 {
		return "", nil
	}
	src := &sourceRow{}
	_, err := db.GetEngine(ctx).Table("login_source").Where("id = ?", u.LoginSource).Cols("type", "name", "cfg").Get(src)
	return src.Name, err
}
