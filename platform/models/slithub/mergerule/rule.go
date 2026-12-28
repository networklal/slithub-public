// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package mergerule holds the approval rules of a repository, their evaluation and the unresolved-thread count of a
// change request (contract W18-CR04b D1, D2, D5). It imports no services or routers.
package mergerule

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"xorm.io/builder"
)

// Rule is one approval rule of a repository. Branches holds branch patterns; empty means every protected branch.
type Rule struct {
	ID                int64              `xorm:"pk autoincr"`
	RepoID            int64              `xorm:"INDEX UNIQUE(repo_name) NOT NULL"`
	Name              string             `xorm:"VARCHAR(100) UNIQUE(repo_name) NOT NULL"`
	RequiredApprovals int                `xorm:"NOT NULL DEFAULT 0"`
	Branches          []string           `xorm:"TEXT JSON NOT NULL"`
	CreatedUnix       timeutil.TimeStamp `xorm:"created"`
	UpdatedUnix       timeutil.TimeStamp `xorm:"updated"`
}

// TableName of Rule.
func (Rule) TableName() string { return "slithub_approval_rule" }

// Approver is one user or one team that may approve a rule; exactly one of UserID and TeamID is set.
type Approver struct {
	ID     int64 `xorm:"pk autoincr"`
	RuleID int64 `xorm:"INDEX NOT NULL"`
	UserID int64 `xorm:"INDEX NOT NULL DEFAULT 0"`
	TeamID int64 `xorm:"INDEX NOT NULL DEFAULT 0"`
}

// TableName of Approver.
func (Approver) TableName() string { return "slithub_approval_rule_approver" }

func init() {
	db.RegisterModel(new(Rule))
	db.RegisterModel(new(Approver))
	erasure.RegisterCleaner("slithub_approval_rule_approver", deleteUserRows)
}

func deleteUserRows(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("user_id = ?", userID).Delete(new(Approver))
}

// ListRules returns the rules of a repository by name.
func ListRules(ctx context.Context, repoID int64) ([]*Rule, error) {
	rules := make([]*Rule, 0, 4)
	return rules, db.GetEngine(ctx).Where("repo_id = ?", repoID).Asc("name", "id").Find(&rules)
}

// GetRule returns the rule id of the repository; util.ErrNotExist for any other.
func GetRule(ctx context.Context, repoID, id int64) (*Rule, error) {
	rule := new(Rule)
	has, err := db.GetEngine(ctx).Where("id = ? AND repo_id = ?", id, repoID).Get(rule)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, util.ErrorWrap(util.ErrNotExist, "approval rule %d does not exist", id)
	}
	return rule, nil
}

// Approvers returns the listed users and teams of a rule, by ID.
func Approvers(ctx context.Context, ruleID int64) (userIDs, teamIDs []int64, err error) {
	var rows []*Approver
	if err := db.GetEngine(ctx).Where("rule_id = ?", ruleID).Asc("id").Find(&rows); err != nil {
		return nil, nil, err
	}
	userIDs, teamIDs = []int64{}, []int64{}
	for _, r := range rows {
		if r.UserID != 0 {
			userIDs = append(userIDs, r.UserID)
		} else {
			teamIDs = append(teamIDs, r.TeamID)
		}
	}
	return userIDs, teamIDs, nil
}

func insertApprovers(ctx context.Context, ruleID int64, userIDs, teamIDs []int64) error {
	for _, id := range userIDs {
		if err := db.Insert(ctx, &Approver{RuleID: ruleID, UserID: id}); err != nil {
			return err
		}
	}
	for _, id := range teamIDs {
		if err := db.Insert(ctx, &Approver{RuleID: ruleID, TeamID: id}); err != nil {
			return err
		}
	}
	return nil
}

// InsertRule stores a new rule and its approvers.
func InsertRule(ctx context.Context, rule *Rule, userIDs, teamIDs []int64) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if rule.Branches == nil {
			rule.Branches = []string{}
		}
		if err := db.Insert(ctx, rule); err != nil {
			return err
		}
		return insertApprovers(ctx, rule.ID, userIDs, teamIDs)
	})
}

// UpdateRule replaces the approvers and always moves UpdatedUnix, so that an approver-only change shows as changed.
func UpdateRule(ctx context.Context, rule *Rule, userIDs, teamIDs []int64) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if rule.Branches == nil {
			rule.Branches = []string{}
		}
		// xorm sets the `updated` column on every update
		if _, err := db.GetEngine(ctx).ID(rule.ID).AllCols().Update(rule); err != nil {
			return err
		}
		if _, err := db.GetEngine(ctx).Where("rule_id = ?", rule.ID).Delete(new(Approver)); err != nil {
			return err
		}
		return insertApprovers(ctx, rule.ID, userIDs, teamIDs)
	})
}

// DeleteRule removes a rule and its approvers.
func DeleteRule(ctx context.Context, rule *Rule) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if _, err := db.GetEngine(ctx).Where("rule_id = ?", rule.ID).Delete(new(Approver)); err != nil {
			return err
		}
		_, err := db.GetEngine(ctx).ID(rule.ID).Delete(new(Rule))
		return err
	})
}

// DeleteRepoRows removes every rule of a deleted repository.
func DeleteRepoRows(ctx context.Context, repoID int64) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		ids := builder.Select("id").From("slithub_approval_rule").Where(builder.Eq{"repo_id": repoID})
		if _, err := db.GetEngine(ctx).Where(builder.In("rule_id", ids)).Delete(new(Approver)); err != nil {
			return err
		}
		_, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(Rule))
		return err
	})
}
