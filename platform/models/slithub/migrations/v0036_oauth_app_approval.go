// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copies of models/slithub/oauthapproval.Approval and Request (contract S42 section 3, BR-IAM-05-015).
type v36OAuthAppApproval struct {
	ID          int64  `xorm:"pk autoincr"`
	OrgID       int64  `xorm:"NOT NULL UNIQUE(org_app)"`
	AppID       int64  `xorm:"NOT NULL UNIQUE(org_app) INDEX"`
	State       string `xorm:"VARCHAR(16) NOT NULL"`
	DecidedBy   int64  `xorm:"NOT NULL DEFAULT 0"`
	DecidedUnix int64  `xorm:"NOT NULL"`
}

func (v36OAuthAppApproval) TableName() string { return "slithub_oauth_app_approval" }

type v36OAuthAppRequest struct {
	ID          int64  `xorm:"pk autoincr"`
	OrgID       int64  `xorm:"NOT NULL UNIQUE(org_app_user)"`
	AppID       int64  `xorm:"NOT NULL UNIQUE(org_app_user) INDEX"`
	RequesterID int64  `xorm:"NOT NULL UNIQUE(org_app_user) INDEX"`
	Reason      string `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	CreatedUnix int64  `xorm:"NOT NULL"`
}

func (v36OAuthAppRequest) TableName() string { return "slithub_oauth_app_request" }

func v36CreateOAuthAppApproval(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v36OAuthAppApproval), new(v36OAuthAppRequest))
}
