// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copies of models/slithub/apps (contract S34 section 3).
type v27App struct {
	ID            int64  `xorm:"pk autoincr"`
	OwnerID       int64  `xorm:"INDEX NOT NULL UNIQUE(owner_name)"`
	LowerName     string `xorm:"VARCHAR(100) NOT NULL UNIQUE(owner_name)"`
	Name          string `xorm:"VARCHAR(100) NOT NULL"`
	Description   string `xorm:"TEXT"`
	CallbackURLs  string `xorm:"TEXT"`
	SetupURL      string `xorm:"TEXT"`
	WebhookURL    string `xorm:"TEXT"`
	WebhookActive bool   `xorm:"NOT NULL DEFAULT false"`
	WebhookSecret string `xorm:"TEXT"`
	Visibility    string `xorm:"VARCHAR(8) NOT NULL"`
	Permissions   string `xorm:"TEXT"`
	Events        string `xorm:"TEXT"`
	BotID         int64  `xorm:"NOT NULL UNIQUE"`
	CreatedBy     int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix   int64  `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix   int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (v27App) TableName() string { return "slithub_app" }

type v27Installation struct {
	ID                 int64  `xorm:"pk autoincr"`
	AppID              int64  `xorm:"INDEX NOT NULL UNIQUE(app_account)"`
	AccountID          int64  `xorm:"INDEX NOT NULL UNIQUE(app_account)"`
	Target             string `xorm:"VARCHAR(16) NOT NULL UNIQUE(app_account)"`
	Permissions        string `xorm:"TEXT"`
	Events             string `xorm:"TEXT"`
	PendingPermissions string `xorm:"TEXT NOT NULL DEFAULT ''"`
	OwnerHookID        int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedBy          int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix        int64  `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix        int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (v27Installation) TableName() string { return "slithub_app_installation" }

type v27InstallationRepo struct {
	ID             int64 `xorm:"pk autoincr"`
	InstallationID int64 `xorm:"NOT NULL UNIQUE(inst_repo)"`
	RepoID         int64 `xorm:"NOT NULL UNIQUE(inst_repo) INDEX"`
	WebhookID      int64 `xorm:"NOT NULL DEFAULT 0"`
}

func (v27InstallationRepo) TableName() string { return "slithub_app_installation_repo" }

type v27Request struct {
	ID          int64  `xorm:"pk autoincr"`
	AppID       int64  `xorm:"INDEX NOT NULL"`
	OrgID       int64  `xorm:"INDEX NOT NULL"`
	RequesterID int64  `xorm:"NOT NULL"`
	RepoIDs     string `xorm:"TEXT"`
	Status      string `xorm:"VARCHAR(10) NOT NULL"`
	DecidedBy   int64  `xorm:"NOT NULL DEFAULT 0"`
	DecidedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
}

func (v27Request) TableName() string { return "slithub_app_request" }

type v27Key struct {
	ID          int64  `xorm:"pk autoincr"`
	AppID       int64  `xorm:"INDEX NOT NULL"`
	PublicKey   string `xorm:"TEXT NOT NULL"`
	Fingerprint string `xorm:"VARCHAR(64) NOT NULL"`
	CreatedBy   int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (v27Key) TableName() string { return "slithub_app_key" }

type v27Token struct {
	TokenID        int64  `xorm:"pk"`
	InstallationID int64  `xorm:"INDEX NOT NULL"`
	Permissions    string `xorm:"TEXT"`
	CreatedUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (v27Token) TableName() string { return "slithub_app_token" }

func v27CreateInstallableApps(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v27App), new(v27Installation), new(v27InstallationRepo), new(v27Request), new(v27Key), new(v27Token))
}
