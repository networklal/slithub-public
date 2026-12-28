// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package rulesuite stores one row per evaluation of a branch or tag rule for a ref update (contract W18-REPO05b D7,
// BR-REPO-05-030). A row holds rule identity, ref, SHAs, actor and result, never a refusal text (RV-10).
package rulesuite

import (
	"context"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

func init() {
	db.RegisterModel(new(Suite))
	erasure.RegisterActorColumn("slithub_rule_suite", "actor_id")
}

// Kinds and results of a suite.
const (
	KindBranch = "branch"
	KindTag    = "tag"

	ResultPass   = "pass"
	ResultFail   = "fail"
	ResultBypass = "bypass"
)

// Suite is one rule evaluation. ActorID is the pusher as the hook knows it (-2 job token, -3 deploy key, 0 erased).
type Suite struct {
	ID          int64              `xorm:"pk autoincr"`
	RepoID      int64              `xorm:"INDEX NOT NULL"`
	RuleKind    string             `xorm:"VARCHAR(10) NOT NULL"`
	RuleID      int64              `xorm:"NOT NULL"`
	RuleName    string             `xorm:"VARCHAR(255) NOT NULL"`
	Ref         string             `xorm:"VARCHAR(255) NOT NULL"`
	BeforeSHA   string             `xorm:"VARCHAR(64) NOT NULL"`
	AfterSHA    string             `xorm:"VARCHAR(64) NOT NULL"`
	ActorID     int64              `xorm:"NOT NULL"`
	Result      string             `xorm:"VARCHAR(10) NOT NULL"`
	CreatedUnix timeutil.TimeStamp `xorm:"created NOT NULL"`
}

func (Suite) TableName() string { return "slithub_rule_suite" }

// Insert adds a row.
func Insert(ctx context.Context, s *Suite) error {
	_, err := db.GetEngine(ctx).Insert(s)
	return err
}

// Options filters the rows of one repository; zero fields do not filter.
type Options struct {
	RepoID   int64
	RuleName string
	ActorID  *int64
	Result   string
	Ref      string
	Since    *time.Time // inclusive
	Before   *time.Time // exclusive
}

func (o *Options) cond() builder.Cond {
	cond := builder.Eq{"repo_id": o.RepoID}
	if o.RuleName != "" {
		cond["rule_name"] = o.RuleName
	}
	if o.ActorID != nil {
		cond["actor_id"] = *o.ActorID
	}
	if o.Result != "" {
		cond["result"] = o.Result
	}
	if o.Ref != "" {
		cond["ref"] = o.Ref
	}
	c := builder.NewCond().And(cond)
	if o.Since != nil {
		c = c.And(builder.Gte{"created_unix": o.Since.Unix()})
	}
	if o.Before != nil {
		c = c.And(builder.Lt{"created_unix": o.Before.Unix()})
	}
	return c
}

// Find returns one page of rows, newest first, and the total count.
func Find(ctx context.Context, o *Options, page, limit int) ([]*Suite, int64, error) {
	total, err := db.GetEngine(ctx).Where(o.cond()).Count(new(Suite))
	if err != nil {
		return nil, 0, err
	}
	var res []*Suite
	err = db.GetEngine(ctx).Where(o.cond()).OrderBy("id DESC").Limit(limit, (page-1)*limit).Find(&res)
	return res, total, err
}

// KeepNewest deletes the rows of the repository older than its newest keep rows: it finds the id of the
// (keep+1)-th newest row and deletes the rows of that repository up to it.
func KeepNewest(ctx context.Context, repoID int64, keep int) error {
	var ids []int64
	if err := db.GetEngine(ctx).Table("slithub_rule_suite").Where("repo_id = ?", repoID).Cols("id").
		OrderBy("id DESC").Limit(1, keep).Find(&ids); err != nil || len(ids) == 0 {
		return err
	}
	_, err := db.GetEngine(ctx).Where("repo_id = ? AND id <= ?", repoID, ids[0]).Delete(new(Suite))
	return err
}

// DeleteRepoRows removes every row of a repository.
func DeleteRepoRows(ctx context.Context, repoID int64) error {
	_, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(Suite))
	return err
}
