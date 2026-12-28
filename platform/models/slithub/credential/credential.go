// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package credential stores expiry times of access tokens and SSH keys (contract S1, BR-ADMIN-01-021, -023).
package credential

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

func init() {
	db.RegisterModel(new(TokenExpiry))
	db.RegisterModel(new(KeyExpiry))
}

// TokenExpiry is the expiry of one access token (side table of access_token.id).
type TokenExpiry struct {
	TokenID     int64              `xorm:"pk"`
	ExpiresUnix timeutil.TimeStamp `xorm:"NOT NULL INDEX"`
}

func (TokenExpiry) TableName() string { return "slithub_token_expiry" }

// KeyExpiry is the expiry of one SSH public key (side table of public_key.id).
type KeyExpiry struct {
	KeyID       int64              `xorm:"pk"`
	ExpiresUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (KeyExpiry) TableName() string { return "slithub_key_expiry" }

// KeyExpired reports whether the key has an expiry in the past.
func KeyExpired(ctx context.Context, keyID int64) (bool, error) {
	row := &KeyExpiry{}
	has, err := db.GetEngine(ctx).Where("key_id = ?", keyID).Get(row)
	if err != nil {
		return false, err
	}
	return has && row.ExpiresUnix <= timeutil.TimeStampNow(), nil
}

// DeleteKeyExpiry removes the row of a public key. // slithub: BR-REPO-03-031
func DeleteKeyExpiry(ctx context.Context, keyID int64) error {
	_, err := db.GetEngine(ctx).Where("key_id = ?", keyID).Delete(new(KeyExpiry))
	return err
}

// DeleteTokenExpiry removes the row of a token.
func DeleteTokenExpiry(ctx context.Context, tokenID int64) error {
	_, err := db.GetEngine(ctx).Where("token_id = ?", tokenID).Delete(new(TokenExpiry))
	return err
}

// DeleteOrphans removes expiry, record and use rows whose token or key no longer exists.
func DeleteOrphans(ctx context.Context) error {
	if _, err := db.GetEngine(ctx).Exec("DELETE FROM slithub_token_expiry WHERE token_id NOT IN (SELECT id FROM access_token)"); err != nil {
		return err
	}
	for _, q := range []string{
		"DELETE FROM slithub_token_record WHERE token_id NOT IN (SELECT id FROM access_token)",
		"DELETE FROM slithub_token_use WHERE token_id NOT IN (SELECT id FROM access_token)",
	} {
		if _, err := db.GetEngine(ctx).Exec(q); err != nil {
			return err
		}
	}
	_, err := db.GetEngine(ctx).Exec("DELETE FROM slithub_key_expiry WHERE key_id NOT IN (SELECT id FROM public_key)")
	return err
}
