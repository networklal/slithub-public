// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copies of the tables of models/slithub/environment (contract W18-PLANS01 D1).
type v61Environment struct {
	ID               int64  `xorm:"pk autoincr"`
	RepoID           int64  `xorm:"INDEX UNIQUE(name) NOT NULL"`
	Name             string `xorm:"VARCHAR(255) NOT NULL"`
	LowerName        string `xorm:"VARCHAR(255) UNIQUE(name) NOT NULL"`
	BranchPolicy     string `xorm:"VARCHAR(16) NOT NULL DEFAULT ''"`
	RequireReviewers bool   `xorm:"NOT NULL DEFAULT false"`
	CreatedUnix      int64  `xorm:"created"`
	UpdatedUnix      int64  `xorm:"updated"`
}

func (v61Environment) TableName() string { return "slithub_environment" }

type v61EnvironmentReviewer struct {
	ID            int64 `xorm:"pk autoincr"`
	EnvironmentID int64 `xorm:"INDEX UNIQUE(entry) NOT NULL"`
	UserID        int64 `xorm:"INDEX UNIQUE(entry) NOT NULL"`
}

func (v61EnvironmentReviewer) TableName() string { return "slithub_environment_reviewer" }

type v61EnvironmentBranch struct {
	ID            int64  `xorm:"pk autoincr"`
	EnvironmentID int64  `xorm:"INDEX UNIQUE(entry) NOT NULL"`
	Name          string `xorm:"VARCHAR(255) UNIQUE(entry) NOT NULL"`
}

func (v61EnvironmentBranch) TableName() string { return "slithub_environment_branch" }

type v61EnvironmentSecret struct {
	ID            int64  `xorm:"pk autoincr"`
	EnvironmentID int64  `xorm:"INDEX UNIQUE(entry) NOT NULL"`
	Name          string `xorm:"VARCHAR(255) UNIQUE(entry) NOT NULL"`
	Data          string `xorm:"LONGTEXT NOT NULL"`
	CreatedUnix   int64  `xorm:"created"`
	UpdatedUnix   int64  `xorm:"updated"`
}

func (v61EnvironmentSecret) TableName() string { return "slithub_environment_secret" }

type v61DeploymentReview struct {
	ID            int64  `xorm:"pk autoincr"`
	RunID         int64  `xorm:"UNIQUE(entry) NOT NULL"`
	RunAttemptID  int64  `xorm:"UNIQUE(entry) NOT NULL"`
	EnvironmentID int64  `xorm:"INDEX UNIQUE(entry) NOT NULL"`
	UserID        int64  `xorm:"NOT NULL"`
	State         string `xorm:"VARCHAR(16) NOT NULL"`
	Comment       string `xorm:"TEXT"`
	CreatedUnix   int64  `xorm:"created"`
}

func (v61DeploymentReview) TableName() string { return "slithub_deployment_review" }

func v61CreateEnvironment(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v61Environment), new(v61EnvironmentReviewer), new(v61EnvironmentBranch), new(v61EnvironmentSecret), new(v61DeploymentReview))
}
