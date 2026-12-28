// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package branchrule

import (
	"context"
	"strconv"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
)

// Lists of a rule and kinds of their entries. Users and teams occur on the pull-request-only list only; the other
// lists keep them in the base columns.
const (
	ListPush     = "push"
	ListMerge    = "merge"
	ListBypass   = "bypass"
	ListBypassPR = "bypass_pr"

	KindRole  = "role"
	KindGroup = "group"
	KindApp   = "app"
	KindUser  = "user"
	KindTeam  = "team"
)

// Actor is one entry of a list of a branch rule; Value is a role key or a decimal ID.
type Actor struct {
	ID     int64  `xorm:"pk autoincr"`
	RuleID int64  `xorm:"INDEX UNIQUE(entry) NOT NULL"`
	RepoID int64  `xorm:"INDEX NOT NULL"`
	List   string `xorm:"VARCHAR(16) UNIQUE(entry) NOT NULL"`
	Kind   string `xorm:"VARCHAR(8) UNIQUE(entry) NOT NULL"`
	Value  string `xorm:"VARCHAR(64) UNIQUE(entry) NOT NULL"`
}

// TableName overrides the xorm default.
func (Actor) TableName() string { return "slithub_branch_rule_actor" }

func init() {
	db.RegisterModel(new(Actor))
	erasure.RegisterCleaner("slithub_branch_rule_actor", DeleteUserEntries)
}

// ReplaceEntries replaces the entries of one list and kind of a rule; no values removes them.
func ReplaceEntries(ctx context.Context, ruleID, repoID int64, list, kind string, values []string) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if _, err := db.GetEngine(ctx).Where("rule_id = ? AND list = ? AND kind = ?", ruleID, list, kind).Delete(new(Actor)); err != nil {
			return err
		}
		for _, v := range values {
			if err := db.Insert(ctx, &Actor{RuleID: ruleID, RepoID: repoID, List: list, Kind: kind, Value: v}); err != nil {
				return err
			}
		}
		return nil
	})
}

// Entries returns the entries of a rule, oldest first.
func Entries(ctx context.Context, ruleID int64) ([]*Actor, error) {
	var rows []*Actor
	return rows, db.GetEngine(ctx).Where("rule_id = ?", ruleID).Asc("id").Find(&rows)
}

// DeleteListEntries removes every entry of one list of a rule.
func DeleteListEntries(ctx context.Context, ruleID int64, list string) error {
	_, err := db.GetEngine(ctx).Where("rule_id = ? AND list = ?", ruleID, list).Delete(new(Actor))
	return err
}

// DeleteEntriesByRule removes the entries of a deleted rule.
func DeleteEntriesByRule(ctx context.Context, ruleID int64) error {
	_, err := db.GetEngine(ctx).Where("rule_id = ?", ruleID).Delete(new(Actor))
	return err
}

// DeleteEntriesByRepo removes the entries of a purged repository.
func DeleteEntriesByRepo(ctx context.Context, repoID int64) error {
	_, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(Actor))
	return err
}

// DeleteUserEntries removes a deleted or erased account from every list.
func DeleteUserEntries(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("kind = ? AND value = ?", KindUser, strconv.FormatInt(userID, 10)).Delete(new(Actor))
}

// DeleteTeamEntries removes a deleted team from every list.
func DeleteTeamEntries(ctx context.Context, teamID int64) error {
	_, err := db.GetEngine(ctx).Where("kind = ? AND value = ?", KindTeam, strconv.FormatInt(teamID, 10)).Delete(new(Actor))
	return err
}
