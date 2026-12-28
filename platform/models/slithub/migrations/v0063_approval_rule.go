// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/mergerule.Rule (contract W18-CR04b D1).
type v63ApprovalRule struct {
	ID                int64    `xorm:"pk autoincr"`
	RepoID            int64    `xorm:"INDEX UNIQUE(repo_name) NOT NULL"`
	Name              string   `xorm:"VARCHAR(100) UNIQUE(repo_name) NOT NULL"`
	RequiredApprovals int      `xorm:"NOT NULL DEFAULT 0"`
	Branches          []string `xorm:"TEXT JSON NOT NULL"`
	CreatedUnix       int64    `xorm:"created"`
	UpdatedUnix       int64    `xorm:"updated"`
}

func (v63ApprovalRule) TableName() string { return "slithub_approval_rule" }

// Frozen copy of models/slithub/mergerule.Approver.
type v63ApprovalRuleApprover struct {
	ID     int64 `xorm:"pk autoincr"`
	RuleID int64 `xorm:"INDEX NOT NULL"`
	UserID int64 `xorm:"INDEX NOT NULL DEFAULT 0"`
	TeamID int64 `xorm:"INDEX NOT NULL DEFAULT 0"`
}

func (v63ApprovalRuleApprover) TableName() string { return "slithub_approval_rule_approver" }

func v63CreateApprovalRule(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v63ApprovalRule), new(v63ApprovalRuleApprover))
}
