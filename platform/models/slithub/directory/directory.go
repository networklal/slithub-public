// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package directory holds the per-source sign-in and auto-registration options and the directory lookups of
// contract S17 (BR-IAM-02-011, -026, -027, -033).
package directory

import (
	"context"
	"strings"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/bindcred"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

// SourceOptions is the side row of a login_source (R3); no row = sign-in on, not listed for auto-registration.
type SourceOptions struct {
	SourceID      int64              `xorm:"pk"`
	SigninEnabled bool               `xorm:"NOT NULL DEFAULT true"`
	AutoRegister  bool               `xorm:"NOT NULL DEFAULT false"`
	UpdatedUnix   timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (SourceOptions) TableName() string { return "slithub_auth_source" }

func init() {
	db.RegisterModel(new(SourceOptions))
}

// GetOptions returns the row of sourceID, or the defaults when there is none.
func GetOptions(ctx context.Context, sourceID int64) (*SourceOptions, error) {
	o := &SourceOptions{SourceID: sourceID}
	has, err := db.GetEngine(ctx).ID(sourceID).Get(o)
	if err != nil {
		return nil, err
	}
	if !has {
		return &SourceOptions{SourceID: sourceID, SigninEnabled: true}, nil
	}
	return o, nil
}

// SaveOptions upserts o.
func SaveOptions(ctx context.Context, o *SourceOptions) error {
	o.UpdatedUnix = timeutil.TimeStampNow()
	has, err := db.GetEngine(ctx).ID(o.SourceID).Exist(new(SourceOptions))
	if err != nil {
		return err
	}
	if has {
		_, err = db.GetEngine(ctx).ID(o.SourceID).Cols("signin_enabled", "auto_register", "updated_unix").Update(o)
		return err
	}
	_, err = db.GetEngine(ctx).Insert(o)
	return err
}

// DeleteOptions removes the row of sourceID.
func DeleteOptions(ctx context.Context, sourceID int64) error {
	_, err := db.GetEngine(ctx).ID(sourceID).Delete(new(SourceOptions))
	return err
}

// BindCredential reads the stored bind DN and password of an LDAP or DLDAP source, decrypted (contract S17 D4).
// ok is false for any other type.
func BindCredential(ctx context.Context, sourceID int64) (dn, password string, ok bool, err error) {
	var row struct {
		Type auth.Type
		Cfg  string
	}
	has, err := db.GetEngine(ctx).Table("login_source").Cols("type", "cfg").Where("id = ?", sourceID).Get(&row)
	if err != nil || !has || (row.Type != auth.LDAP && row.Type != auth.DLDAP) {
		return "", "", false, err
	}
	var c struct{ BindDN, BindDNEncrypt, BindPasswordEncrypt string }
	if err := json.UnmarshalHandleDoubleEncode([]byte(row.Cfg), &c); err != nil {
		return "", "", false, err
	}
	dn = bindcred.Open(c.BindDNEncrypt, c.BindDN)
	if c.BindPasswordEncrypt != "" {
		password, err = secret.DecryptSecret(setting.SecretKey, c.BindPasswordEncrypt)
		if err != nil {
			return "", "", false, err
		}
	}
	return dn, password, true, nil
}

// LinkableUserByEmail finds the individual user owning an activated address (primary or secondary) equal to email.
func LinkableUserByEmail(ctx context.Context, email string) (*user_model.User, error) {
	lower := strings.ToLower(strings.TrimSpace(email))
	addr, has, err := db.Get[user_model.EmailAddress](ctx, builder.Eq{"lower_email": lower, "is_activated": true})
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, user_model.ErrUserNotExist{Name: email}
	}
	u, err := user_model.GetUserByID(ctx, addr.UID)
	if err != nil {
		return nil, err
	}
	if !u.IsIndividual() {
		return nil, user_model.ErrUserNotExist{UID: u.ID}
	}
	return u, nil
}

// EmailActivated reports whether uid owns an activated address equal to email.
func EmailActivated(ctx context.Context, uid int64, email string) bool {
	has, err := db.GetEngine(ctx).Where(builder.Eq{"uid": uid, "lower_email": strings.ToLower(strings.TrimSpace(email)), "is_activated": true}).Exist(new(user_model.EmailAddress))
	if err != nil {
		log.Error("directory: email activation lookup for user %d: %v", uid, err)
		return false
	}
	return has
}

// CreatedMeanwhile answers the account named name of source sourceID when a directory sign-in failed to create it
// (createErr) because the scheduled user sync created it in the meantime (BR-IAM-02-021); nil otherwise. An account
// of another source is never answered, so the race cannot hand a directory sign-in a local account.
func CreatedMeanwhile(ctx context.Context, createErr error, name string, sourceID int64) *user_model.User {
	if createErr == nil {
		return nil
	}
	u, err := user_model.GetIndividualUserByName(ctx, name)
	if err != nil || u.LoginSource != sourceID {
		return nil
	}
	return u
}
