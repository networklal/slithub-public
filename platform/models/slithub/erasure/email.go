// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package erasure

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/timeutil"
)

// ErasedEmail is one row of slithub_erased_email: the keyed hash of an e-mail of a deleted account.
type ErasedEmail struct {
	EmailEntry  string             `xorm:"VARCHAR(64) pk"`
	CreatedUnix timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
}

func (ErasedEmail) TableName() string { return "slithub_erased_email" }

// EmailEntry is the lowercase hex HMAC-SHA256 of the lowercased e-mail under a key derived from SECRET_KEY
// (the pattern of the audit IPEntry, with its own label).
func EmailEntry(email string) string {
	k := hmac.New(sha256.New, []byte(setting.SecretKey))
	_, _ = k.Write([]byte("slithub.erasure.email"))
	m := hmac.New(sha256.New, k.Sum(nil))
	_, _ = m.Write([]byte(strings.ToLower(strings.TrimSpace(email))))
	return hex.EncodeToString(m.Sum(nil))
}

// AccountEmails returns the e-mails recorded for a deleted account: each activated address and both no-reply forms.
func AccountEmails(ctx context.Context, u *user_model.User) ([]string, error) {
	var rows []*user_model.EmailAddress
	if err := db.GetEngine(ctx).Where("uid = ? AND is_activated = ?", u.ID, true).Find(&rows); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(rows)+2)
	for _, r := range rows {
		out = append(out, r.Email)
	}
	return append(out, u.GetPlaceholderEmail(), u.LowerName+"@"+setting.Service.NoReplyAddress), nil
}

// RecordErasedEmails stores the keyed e-mails of the account; duplicates are ignored. It returns how many it holds.
func RecordErasedEmails(ctx context.Context, u *user_model.User) (int64, error) {
	emails, err := AccountEmails(ctx, u)
	if err != nil {
		return 0, err
	}
	now := timeutil.TimeStampNow()
	for _, e := range emails {
		entry := EmailEntry(e)
		has, err := db.GetEngine(ctx).ID(entry).Exist(new(ErasedEmail))
		if err != nil {
			return 0, err
		}
		if !has {
			if err := db.Insert(ctx, &ErasedEmail{EmailEntry: entry, CreatedUnix: now}); err != nil {
				return 0, err
			}
		}
	}
	return int64(len(emails)), nil
}

// IsErasedEmail reports whether the e-mail belonged to a deleted account.
func IsErasedEmail(ctx context.Context, email string) bool {
	if strings.TrimSpace(email) == "" {
		return false
	}
	has, err := db.GetEngine(ctx).ID(EmailEntry(email)).Exist(new(ErasedEmail))
	return err == nil && has
}

func isNoReply(email string) bool {
	return strings.HasSuffix(strings.ToLower(email), "@"+strings.ToLower(setting.Service.NoReplyAddress))
}

// CommitUserByEmail is GetUserByEmail for commit attribution: an e-mail of a deleted account gives the ghost user (C2 H2b).
func CommitUserByEmail(ctx context.Context, email string) (*user_model.User, error) {
	if isNoReply(email) && IsErasedEmail(ctx, email) {
		return user_model.NewGhostUser(), nil
	}
	u, err := user_model.GetUserByEmail(ctx, email)
	if user_model.IsErrUserNotExist(err) && IsErasedEmail(ctx, email) {
		return user_model.NewGhostUser(), nil
	}
	return u, err
}

// CommitUsersByEmails is GetUsersByEmails for commit attribution: erased e-mails without a user map to the ghost user.
func CommitUsersByEmails(ctx context.Context, emails []string) (*user_model.EmailUserMap, error) {
	found, err := user_model.GetUsersByEmails(ctx, emails)
	if err != nil {
		return nil, err
	}
	m := make(map[string]*user_model.User, len(emails))
	for _, e := range emails {
		key := strings.ToLower(e)
		u := found.GetByEmail(e)
		if (u == nil || isNoReply(e)) && IsErasedEmail(ctx, e) {
			u = user_model.NewGhostUser()
		}
		if u != nil {
			m[key] = u
		}
	}
	return user_model.NewEmailUserMap(m), nil
}

// OnUserDelete runs inside every account deletion transaction (hook H1): it records the account's e-mails
// and runs the registered cleaners; an error rolls the deletion back.
func OnUserDelete(ctx context.Context, userID int64) error {
	u, err := user_model.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if _, err := RecordErasedEmails(ctx, u); err != nil {
		return err
	}
	_, err = RunCleaners(ctx, userID)
	return err
}
