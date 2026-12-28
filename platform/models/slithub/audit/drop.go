// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

// Drop names a chained Git event deleted by its shorter retention (contract S40 section 3, BR-GOV-02-009); Verify
// accepts the missing event of a chain row that a drop row names.
type Drop struct {
	EventID     int64              `xorm:"pk"`
	Seq         int64              `xorm:"INDEX NOT NULL"`
	Action      string             `xorm:"VARCHAR(64) NOT NULL"`
	DroppedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (*Drop) TableName() string { return "slithub_audit_drop" }

func init() {
	db.RegisterModel(new(Drop))
}

// InsertDrops writes drop rows.
func InsertDrops(ctx context.Context, drops []*Drop) error {
	if len(drops) == 0 {
		return nil
	}
	_, err := db.GetEngine(ctx).Insert(drops)
	return err
}

// GitDropActions are the actions whose events a drop row may name (audit.git_retention_days, contract S40 4.3).
var GitDropActions = []string{"git_fetch", "git_push"}

// DropsFor returns the drop rows of eventIDs by event ID.
func DropsFor(ctx context.Context, eventIDs []int64) (map[int64]*Drop, error) {
	m := map[int64]*Drop{}
	if len(eventIDs) == 0 {
		return m, nil
	}
	var drops []*Drop
	if err := db.GetEngine(ctx).In("event_id", eventIDs).Find(&drops); err != nil {
		return nil, err
	}
	for _, d := range drops {
		m[d.EventID] = d
	}
	return m, nil
}

// DropEventsBefore deletes at most limit of the oldest chained events of actions recorded before cutoff and writes a
// drop row for each, in one transaction under the head lock; the chain rows stay, so the chain keeps its links. It
// returns the count; a caller loops until a batch is short (X15-27).
func DropEventsBefore(ctx context.Context, actions []string, cutoff timeutil.TimeStamp, limit int) (int64, error) {
	if len(actions) == 0 {
		return 0, nil
	}
	return db.WithTx2(ctx, func(ctx context.Context) (int64, error) {
		if err := lockHead(ctx); err != nil {
			return 0, err
		}
		type victim struct {
			EventID int64
			Seq     int64
			Action  string
		}
		var vs []victim
		if err := db.GetEngine(ctx).Table("slithub_audit_chain").
			Select("slithub_audit_chain.event_id, slithub_audit_chain.seq, audit_event.action").
			Join("INNER", "audit_event", "audit_event.id = slithub_audit_chain.event_id").
			Where(builder.In("audit_event.action", actions).And(builder.Lt{"audit_event.timestamp_unix": cutoff})).
			OrderBy("slithub_audit_chain.seq").Limit(limit).Find(&vs); err != nil {
			return 0, err
		}
		if len(vs) == 0 {
			return 0, nil
		}
		now := timeutil.TimeStampNow()
		ids := make([]int64, len(vs))
		drops := make([]*Drop, len(vs))
		for i, v := range vs {
			ids[i] = v.EventID
			drops[i] = &Drop{EventID: v.EventID, Seq: v.Seq, Action: v.Action, DroppedUnix: now}
		}
		if err := InsertDrops(ctx, drops); err != nil {
			return 0, err
		}
		return db.GetEngine(ctx).In("id", ids).Delete(new(audit_model.Event))
	})
}
