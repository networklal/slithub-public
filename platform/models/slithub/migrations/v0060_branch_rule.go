// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/branchrule.DefaultRule (contract W18-REPO05a 4.1).
type v60DefaultBranchRule struct {
	RepoID      int64 `xorm:"pk"`
	RuleID      int64 `xorm:"UNIQUE NOT NULL"`
	CreatedUnix int64 `xorm:"created"`
}

func (v60DefaultBranchRule) TableName() string { return "slithub_default_branch_rule" }

// Frozen copy of models/slithub/branchrule.Actor (contract W18-REPO05a 4.3).
type v60BranchRuleActor struct {
	ID     int64  `xorm:"pk autoincr"`
	RuleID int64  `xorm:"INDEX UNIQUE(entry) NOT NULL"`
	RepoID int64  `xorm:"INDEX NOT NULL"`
	List   string `xorm:"VARCHAR(16) UNIQUE(entry) NOT NULL"`
	Kind   string `xorm:"VARCHAR(8) UNIQUE(entry) NOT NULL"`
	Value  string `xorm:"VARCHAR(64) UNIQUE(entry) NOT NULL"`
}

func (v60BranchRuleActor) TableName() string { return "slithub_branch_rule_actor" }

func v60CreateBranchRule(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v60DefaultBranchRule), new(v60BranchRuleActor))
}
