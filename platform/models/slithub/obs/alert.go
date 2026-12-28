// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package obs holds the alert rows and cursors of the observability service (contract C5 section 3, NFR-026).
package obs

import (
	"context"

	"gitea.dev/models/db"
)

func init() {
	db.RegisterModel(new(Alert))
	db.RegisterModel(new(Cursor))
}

// Alert states.
const (
	StateFiring   = "firing"
	StateResolved = "resolved"
)

// Alert is one row of slithub_alert: one firing of a rule.
type Alert struct {
	ID           int64  `xorm:"pk autoincr"`
	Rule         string `xorm:"VARCHAR(64) NOT NULL INDEX(rule_state)"`
	State        string `xorm:"VARCHAR(16) NOT NULL INDEX(rule_state)"`
	Value        int64  `xorm:"NOT NULL DEFAULT 0"`
	Threshold    int64  `xorm:"NOT NULL DEFAULT 0"`
	FiredUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
	LastSeenUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	ResolvedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (Alert) TableName() string { return "slithub_alert" }

// FiringAlert returns the firing row of a rule, or nil.
func FiringAlert(ctx context.Context, rule string) (*Alert, error) {
	a := &Alert{}
	has, err := db.GetEngine(ctx).Where("rule = ? AND state = ?", rule, StateFiring).Get(a)
	if err != nil || !has {
		return nil, err
	}
	return a, nil
}

// InsertAlert stores a new row.
func InsertAlert(ctx context.Context, a *Alert) error { return db.Insert(ctx, a) }

// UpdateAlert writes the given columns of a row.
func UpdateAlert(ctx context.Context, a *Alert, cols ...string) error {
	_, err := db.GetEngine(ctx).ID(a.ID).Cols(cols...).Update(a)
	return err
}

// ListAlerts returns a page of rows, newest first, filtered by state when not empty, and the total.
func ListAlerts(ctx context.Context, state string, page, limit int) ([]*Alert, int64, error) {
	sess := db.GetEngine(ctx).Desc("id")
	if state != "" {
		sess = sess.Where("state = ?", state)
	}
	if page < 1 {
		page = 1
	}
	var rows []*Alert
	total, err := sess.Limit(limit, (page-1)*limit).FindAndCount(&rows)
	return rows, total, err
}

// AlertsSince returns the rows fired at or after a Unix time, newest first.
func AlertsSince(ctx context.Context, since int64) ([]*Alert, error) {
	var rows []*Alert
	return rows, db.GetEngine(ctx).Where("fired_unix >= ?", since).Desc("id").Find(&rows)
}
