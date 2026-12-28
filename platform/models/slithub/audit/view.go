// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"

	"xorm.io/builder"
)

// chainedCond is opts' condition with the keyset bounds over slithub_audit_chain.seq (contract S16 section 3).
// The column names of ToConds do not occur in the chain table, so they need no table prefix.
func chainedCond(opts *audit_model.EventSearchOptions, beforeSeq, afterSeq int64) builder.Cond {
	cond := opts.ToConds()
	if beforeSeq > 0 {
		cond = cond.And(builder.Lt{"slithub_audit_chain.seq": beforeSeq})
	}
	if afterSeq > 0 {
		cond = cond.And(builder.Gt{"slithub_audit_chain.seq": afterSeq})
	}
	return cond
}

type chainedEvent struct {
	Event audit_model.Event `xorm:"extends"`
	Chain ChainRow          `xorm:"extends"`
}

func (chainedEvent) TableName() string { return "audit_event" }

// FindChained lists events that have a chain row, ordered by seq (DESC unless asc), with seq < beforeSeq and
// seq > afterSeq when those are positive, at most limit rows (BR-GOV-02-018 #3). offset skips rows (the F2 project
// endpoint's page without cursor).
func FindChained(ctx context.Context, opts *audit_model.EventSearchOptions, beforeSeq, afterSeq int64, asc bool, limit, offset int) ([]*audit_model.Event, map[int64]*ChainRow, error) {
	order := "slithub_audit_chain.seq DESC"
	if asc {
		order = "slithub_audit_chain.seq ASC"
	}
	var rows []*chainedEvent
	err := db.GetEngine(ctx).Table("audit_event").
		Join("INNER", "slithub_audit_chain", "slithub_audit_chain.event_id = audit_event.id").
		Where(chainedCond(opts, beforeSeq, afterSeq)).OrderBy(order).Limit(limit, offset).Find(&rows)
	if err != nil {
		return nil, nil, err
	}
	events := make([]*audit_model.Event, len(rows))
	chain := make(map[int64]*ChainRow, len(rows))
	for i, r := range rows {
		events[i] = &r.Event
		c := r.Chain
		chain[r.Event.ID] = &c
	}
	return events, chain, nil
}

// CountChained counts the events FindChained would list without bounds.
func CountChained(ctx context.Context, opts *audit_model.EventSearchOptions) (int64, error) {
	return db.GetEngine(ctx).Table("audit_event").
		Join("INNER", "slithub_audit_chain", "slithub_audit_chain.event_id = audit_event.id").
		Where(chainedCond(opts, 0, 0)).Count()
}
