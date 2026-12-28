// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package setting stores slithub registry values per scope and fills the registry cache.
package setting

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
)

func init() {
	db.RegisterModel(new(Setting))
}

// Setting is one stored registry value; Value is JSON text.
type Setting struct {
	ID          int64              `xorm:"pk autoincr"`
	ScopeKind   string             `xorm:"VARCHAR(16) NOT NULL UNIQUE(s)"`
	ScopeID     int64              `xorm:"NOT NULL UNIQUE(s)"`
	SettingKey  string             `xorm:"VARCHAR(128) NOT NULL UNIQUE(s)"`
	Value       string             `xorm:"TEXT NOT NULL"`
	Locked      bool               `xorm:"NOT NULL DEFAULT false"`
	UpdatedBy   int64              `xorm:"NOT NULL"`
	UpdatedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (Setting) TableName() string { return "slithub_setting" }

// Decode returns the row's value checked against its entry; ok is false for an unknown key or a bad value.
func (s *Setting) Decode() (any, bool) {
	e, ok := registry.Lookup(s.SettingKey)
	if !ok {
		return nil, false
	}
	var v any
	if err := json.Unmarshal([]byte(s.Value), &v); err != nil {
		return nil, false
	}
	v, err := registry.Validate(e, "", v)
	return v, err == nil
}

// Load reads all rows into the registry cache; rows with an unknown key or a bad value are skipped.
func Load(ctx context.Context) error {
	rows, err := All(ctx)
	if err != nil {
		return err
	}
	values := make([]registry.Value, 0, len(rows))
	for _, r := range rows {
		v, ok := r.Decode()
		if !ok {
			log.Warn("slithub setting %d (%s) skipped: unknown key or bad value", r.ID, r.SettingKey)
			continue
		}
		values = append(values, registry.Value{
			ScopeKind: registry.ScopeKind(r.ScopeKind), ScopeID: r.ScopeID, Key: r.SettingKey,
			Value: v, Locked: r.Locked, UpdatedBy: r.UpdatedBy, UpdatedUnix: int64(r.UpdatedUnix),
		})
	}
	registry.Replace(values)
	return nil
}

// LoadForCLI fills the cache in a CLI process (gitea admin ...), so egress switches and limits set through F3 apply
// there too; before the table exists (gitea migrate on a new database) it only warns and defaults apply.
func LoadForCLI(ctx context.Context) {
	if err := Load(ctx); err != nil {
		log.Warn("slithub settings not loaded, registry defaults apply: %v", err)
	}
}

// All returns every row.
func All(ctx context.Context) ([]*Setting, error) {
	var rows []*Setting
	return rows, db.GetEngine(ctx).Asc("id").Find(&rows)
}

// Get returns the row at a scope.
func Get(ctx context.Context, kind registry.ScopeKind, scopeID int64, key string) (*Setting, bool, error) {
	s := &Setting{}
	has, err := db.GetEngine(ctx).Where("scope_kind = ? AND scope_id = ? AND setting_key = ?", string(kind), scopeID, key).Get(s)
	if err != nil || !has {
		return nil, false, err
	}
	return s, true, nil
}

// Upsert inserts s, or updates it by id.
func Upsert(ctx context.Context, s *Setting) error {
	if s.ID == 0 {
		return db.Insert(ctx, s)
	}
	_, err := db.GetEngine(ctx).Where("id = ?", s.ID).Cols("value", "locked", "updated_by", "updated_unix").Update(s)
	return err
}

// Delete removes the row at a scope.
func Delete(ctx context.Context, kind registry.ScopeKind, scopeID int64, key string) error {
	_, err := db.GetEngine(ctx).Where("scope_kind = ? AND scope_id = ? AND setting_key = ?", string(kind), scopeID, key).Delete(new(Setting))
	return err
}
