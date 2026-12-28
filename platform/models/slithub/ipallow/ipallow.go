// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package ipallow stores the IP allow lists (contract S47 section 3, BR-ORG-04-018): the instance list (owner 0)
// and the lists of organisations and subgroups.
package ipallow

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/timeutil"
)

// Entry is a row of slithub_ip_allow; OwnerID 0 is the instance list. CIDR is the masked canonical form.
type Entry struct {
	ID          int64              `xorm:"pk autoincr"`
	OwnerID     int64              `xorm:"NOT NULL INDEX UNIQUE(owner_cidr)"`
	CIDR        string             `xorm:"'cidr' VARCHAR(50) NOT NULL UNIQUE(owner_cidr)"`
	Description string             `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	CreatedBy   int64              `xorm:"NOT NULL"`
	CreatedUnix timeutil.TimeStamp `xorm:"created"`
}

func (Entry) TableName() string { return "slithub_ip_allow" }

func init() {
	db.RegisterModel(new(Entry))
	erasure.RegisterActorColumn("slithub_ip_allow", "created_by")
}

// List returns the entries of ownerID, oldest first.
func List(ctx context.Context, ownerID int64) ([]*Entry, error) {
	var rows []*Entry
	return rows, db.GetEngine(ctx).Where("owner_id = ?", ownerID).Asc("id").Find(&rows)
}

// ListOwners returns the entries of the given owners keyed by owner; an owner without entries has no key.
func ListOwners(ctx context.Context, ownerIDs []int64) (map[int64][]*Entry, error) {
	out := map[int64][]*Entry{}
	if len(ownerIDs) == 0 {
		return out, nil
	}
	var rows []*Entry
	if err := db.GetEngine(ctx).In("owner_id", ownerIDs).Asc("id").Find(&rows); err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.OwnerID] = append(out[r.OwnerID], r)
	}
	return out, nil
}

// Insert stores e.
func Insert(ctx context.Context, e *Entry) error {
	return db.Insert(ctx, e)
}

// Delete removes the entry id of ownerID and returns it; nil when no such row belongs to that owner.
func Delete(ctx context.Context, ownerID, id int64) (*Entry, error) {
	e := &Entry{}
	has, err := db.GetEngine(ctx).Where("id = ? AND owner_id = ?", id, ownerID).Get(e)
	if err != nil || !has {
		return nil, err
	}
	if _, err := db.GetEngine(ctx).Where("id = ? AND owner_id = ?", id, ownerID).Delete(new(Entry)); err != nil {
		return nil, err
	}
	return e, nil
}

// Count returns the number of entries of every list.
func Count(ctx context.Context) (int64, error) {
	return db.GetEngine(ctx).Count(new(Entry))
}
