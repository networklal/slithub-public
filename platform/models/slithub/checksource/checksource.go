// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package checksource stores the pinned sources of required status checks (contract W18-REPO05b D1, BR-REPO-05-007).
package checksource

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/timeutil"
)

func init() {
	db.RegisterModel(new(Source))
	erasure.RegisterActorColumn("slithub_status_check_source", "source_user_id")
}

// Source pins one required check pattern (an entry of status_check_contexts) of a branch rule to one account.
// SourceUserID is -2 for the built-in pipelines (gitea-actions); 0 after the account was erased.
type Source struct {
	ID           int64              `xorm:"pk autoincr"`
	RepoID       int64              `xorm:"INDEX NOT NULL"`
	RuleID       int64              `xorm:"UNIQUE(rule_context) NOT NULL"`
	Context      string             `xorm:"UNIQUE(rule_context) NOT NULL"`
	SourceUserID int64              `xorm:"NOT NULL"`
	CreatedUnix  timeutil.TimeStamp `xorm:"created NOT NULL"`
}

func (Source) TableName() string { return "slithub_status_check_source" }

// ListByRule returns the pins of a rule.
func ListByRule(ctx context.Context, ruleID int64) ([]*Source, error) {
	var res []*Source
	return res, db.GetEngine(ctx).Where("rule_id = ?", ruleID).OrderBy("id").Find(&res)
}

// Replace swaps the pins of a rule for the given context to source ID map; call it inside a transaction.
func Replace(ctx context.Context, repoID, ruleID int64, pins map[string]int64) error {
	e := db.GetEngine(ctx)
	if _, err := e.Where("rule_id = ?", ruleID).Delete(new(Source)); err != nil {
		return err
	}
	for c, id := range pins {
		if _, err := e.Insert(&Source{RepoID: repoID, RuleID: ruleID, Context: c, SourceUserID: id}); err != nil {
			return err
		}
	}
	return nil
}

// DeleteNotIn removes the pins of a rule whose context is not in keep.
func DeleteNotIn(ctx context.Context, ruleID int64, keep []string) error {
	sess := db.GetEngine(ctx).Where("rule_id = ?", ruleID)
	if len(keep) > 0 {
		sess = sess.NotIn("context", keep)
	}
	_, err := sess.Delete(new(Source))
	return err
}

// DeleteByRule removes every pin of a rule.
func DeleteByRule(ctx context.Context, ruleID int64) error {
	_, err := db.GetEngine(ctx).Where("rule_id = ?", ruleID).Delete(new(Source))
	return err
}

// DeleteRepoRows removes every pin of a repository.
func DeleteRepoRows(ctx context.Context, repoID int64) error {
	_, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(Source))
	return err
}
