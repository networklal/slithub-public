// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// v19OAuthToken is a frozen copy of models/slithub/oauthtoken.Token (contract S20 section 3).
type v19OAuthToken struct {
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

func (v19OAuthToken) TableName() string { return "slithub_oauth_token" }

// v19OAuthAppScope is a frozen copy of models/slithub/oauthtoken.AppScope.
type v19OAuthAppScope struct {
	AppID       int64  `xorm:"pk"`
	Scopes      string `xorm:"TEXT NOT NULL"`
	UpdatedBy   int64  `xorm:"NOT NULL"`
	UpdatedUnix int64  `xorm:"NOT NULL"`
}

func (v19OAuthAppScope) TableName() string { return "slithub_oauth_app_scope" }

func v19CreateOAuthTokens(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v19OAuthToken), new(v19OAuthAppScope))
}
