// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/checksource.Source (contract W18-REPO05b D1).
type v47StatusCheckSource struct {
	ID           int64  `xorm:"pk autoincr"`
	RepoID       int64  `xorm:"INDEX NOT NULL"`
	RuleID       int64  `xorm:"UNIQUE(rule_context) NOT NULL"`
	Context      string `xorm:"UNIQUE(rule_context) NOT NULL"`
	SourceUserID int64  `xorm:"NOT NULL"`
	CreatedUnix  int64  `xorm:"created NOT NULL"`
}

func (v47StatusCheckSource) TableName() string { return "slithub_status_check_source" }

// Frozen copy of models/slithub/rulesuite.Suite (contract W18-REPO05b D7).
type v47RuleSuite struct {
	ID          int64  `xorm:"pk autoincr"`
	RepoID      int64  `xorm:"INDEX NOT NULL"`
	RuleKind    string `xorm:"VARCHAR(10) NOT NULL"`
	RuleID      int64  `xorm:"NOT NULL"`
	RuleName    string `xorm:"VARCHAR(255) NOT NULL"`
	Ref         string `xorm:"VARCHAR(255) NOT NULL"`
	BeforeSHA   string `xorm:"VARCHAR(64) NOT NULL"`
	AfterSHA    string `xorm:"VARCHAR(64) NOT NULL"`
	ActorID     int64  `xorm:"NOT NULL"`
	Result      string `xorm:"VARCHAR(10) NOT NULL"`
	CreatedUnix int64  `xorm:"created NOT NULL"`
}

func (v47RuleSuite) TableName() string { return "slithub_rule_suite" }

func v47CreateRuleSuiteAndCheckSource(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v47StatusCheckSource), new(v47RuleSuite))
}
