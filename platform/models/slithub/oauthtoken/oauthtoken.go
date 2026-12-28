// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package oauthtoken keeps one record per issued OAuth token pair and the scope lists of OAuth applications
// (contract S20, BR-API-04-009, -013). models/auth imports it, so it never imports models/auth or the erasure model.
package oauthtoken

import (
	"context"
	"strconv"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

func init() {
	db.RegisterModel(new(Token))
	db.RegisterModel(new(AppScope))
}

// Revoke reasons.
const (
	ReasonCap    = "cap"
	ReasonClient = "client"
)

// Token is one issued access and refresh token pair; its ID is the JWT jti of both tokens.
type Token struct {
	ID           int64  `xorm:"pk autoincr"`
	GrantID      int64  `xorm:"NOT NULL INDEX"`
	UserID       int64  `xorm:"NOT NULL INDEX(user_app)"`
	AppID        int64  `xorm:"NOT NULL INDEX(user_app)"`
	Scope        string `xorm:"TEXT NOT NULL"`
	CreatedUnix  int64  `xorm:"NOT NULL"`
	ExpiresUnix  int64  `xorm:"NOT NULL"`
	UsedUnix     int64  `xorm:"NOT NULL DEFAULT 0"`
	RevokedUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
	RevokeReason string `xorm:"VARCHAR(16) NOT NULL DEFAULT ''"`
}

func (Token) TableName() string { return "slithub_oauth_token" }

// AppScope is the scope list of one OAuth application (side table of oauth2_application.id, R3).
type AppScope struct {
	AppID       int64  `xorm:"pk"`
	Scopes      string `xorm:"TEXT NOT NULL"`
	UpdatedBy   int64  `xorm:"NOT NULL"`
	UpdatedUnix int64  `xorm:"NOT NULL"`
}

func (AppScope) TableName() string { return "slithub_oauth_app_scope" }

func nowUnix() int64 { return int64(timeutil.TimeStampNow()) }

// Insert stores a new token record and sets its ID.
func Insert(ctx context.Context, t *Token) error {
	_, err := db.GetEngine(ctx).Insert(t)
	return err
}

func parseJTI(jti string) (int64, bool) {
	id, err := strconv.ParseInt(jti, 10, 64)
	return id, err == nil && id > 0
}

// Check reports whether a token with this jti may still be used for grantID. An empty jti (a token issued before
// the slice) passes. With markUsed the first use is recorded.
func Check(ctx context.Context, jti string, grantID int64, markUsed bool) bool {
	if jti == "" {
		return true
	}
	id, ok := parseJTI(jti)
	if !ok {
		return false
	}
	t := &Token{}
	has, err := db.GetEngine(ctx).ID(id).Get(t)
	if err != nil || !has || t.GrantID != grantID || t.RevokedUnix != 0 {
		return false
	}
	if markUsed && t.UsedUnix == 0 {
		_, _ = db.GetEngine(ctx).Exec("UPDATE slithub_oauth_token SET used_unix = ? WHERE id = ? AND used_unix = 0", nowUnix(), id)
	}
	return true
}

// Get returns the record of a jti, or nil when there is none.
func Get(ctx context.Context, jti string) (*Token, error) {
	id, ok := parseJTI(jti)
	if !ok {
		return nil, nil
	}
	t := &Token{}
	has, err := db.GetEngine(ctx).ID(id).Get(t)
	if err != nil || !has {
		return nil, err
	}
	return t, nil
}

// Active lists the unrevoked, unexpired records of one user, application and scope, oldest first.
func Active(ctx context.Context, userID, appID int64, scope string, now int64) ([]*Token, error) {
	var list []*Token
	err := db.GetEngine(ctx).Where("user_id = ? AND app_id = ? AND scope = ? AND revoked_unix = 0 AND expires_unix > ?", userID, appID, scope, now).
		OrderBy("id").Find(&list)
	return list, err
}

// Revoke marks one record revoked.
func Revoke(ctx context.Context, id int64, reason string, now int64) error {
	_, err := db.GetEngine(ctx).Exec("UPDATE slithub_oauth_token SET revoked_unix = ?, revoke_reason = ? WHERE id = ? AND revoked_unix = 0", now, reason, id)
	return err
}

// DeleteExpired deletes the expired records of one user and application.
func DeleteExpired(ctx context.Context, userID, appID, now int64) error {
	_, err := db.GetEngine(ctx).Where("user_id = ? AND app_id = ? AND expires_unix < ?", userID, appID, now).Delete(new(Token))
	return err
}

// DeleteByGrantOfUser deletes the records of a grant (the condition of auth.RevokeOAuth2Grant).
func DeleteByGrantOfUser(ctx context.Context, grantID, userID int64) error {
	_, err := db.GetEngine(ctx).Where("grant_id = ? AND user_id = ?", grantID, userID).Delete(new(Token))
	return err
}

// DeleteByApp deletes the records and the scope list of an application.
func DeleteByApp(ctx context.Context, appID int64) error {
	if _, err := db.GetEngine(ctx).Where("app_id = ?", appID).Delete(new(Token)); err != nil {
		return err
	}
	_, err := db.GetEngine(ctx).Where("app_id = ?", appID).Delete(new(AppScope))
	return err
}

// DeleteByUser deletes the records of an account (erasure cleaner signature, C2 4.4).
func DeleteByUser(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("user_id = ?", userID).Delete(new(Token))
}

// DeleteAppScopesOfOwner deletes the scope lists of the applications an account owns.
func DeleteAppScopesOfOwner(ctx context.Context, ownerID int64) error {
	_, err := db.GetEngine(ctx).Where(builder.In("app_id", builder.Select("id").From("oauth2_application").Where(builder.Eq{"uid": ownerID}))).
		Delete(new(AppScope))
	return err
}

// GetAppScopes returns the scope list of an application; nil means no restriction.
func GetAppScopes(ctx context.Context, appID int64) ([]string, error) {
	row := &AppScope{}
	has, err := db.GetEngine(ctx).ID(appID).Get(row)
	if err != nil || !has || row.Scopes == "" {
		return nil, err
	}
	return strings.Fields(row.Scopes), nil
}

// SetAppScopes stores the scope list of an application; an empty list deletes the row.
func SetAppScopes(ctx context.Context, appID int64, scopes []string, by int64) error {
	e := db.GetEngine(ctx)
	if _, err := e.ID(appID).Delete(new(AppScope)); err != nil {
		return err
	}
	if len(scopes) == 0 {
		return nil
	}
	_, err := e.Insert(&AppScope{AppID: appID, Scopes: strings.Join(scopes, " "), UpdatedBy: by, UpdatedUnix: nowUnix()})
	return err
}
