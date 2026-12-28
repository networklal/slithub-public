// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/modules/graceful"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
)

// TreeVersion is the single row that orders committed group tree changes.
type TreeVersion struct {
	ID      int64 `xorm:"pk"`
	Version int64 `xorm:"NOT NULL DEFAULT 0"`
}

func (TreeVersion) TableName() string { return "slithub_group_tree_version" }

var loadedVersion atomic.Int64

// reloadTick bounds the normal polling delay. It is internal, not operator-tunable (A-50).
const reloadTick = time.Second

func init() {
	db.RegisterModel(new(TreeVersion))
	loadedVersion.Store(-1)
}

func raiseVersion(ctx context.Context) error {
	n, err := db.GetEngine(ctx).ID(1).Incr("version").Update(new(TreeVersion))
	if err != nil {
		return err
	}
	if n == 0 {
		return db.Insert(ctx, &TreeVersion{ID: 1, Version: 1})
	}
	return nil
}

func readVersion(ctx context.Context) (int64, error) {
	var row TreeVersion
	_, err := db.GetEngine(ctx).ID(1).Get(&row)
	return row.Version, err
}

// LockVersion locks the counter without raising it, before the caller acquires other row locks.
func LockVersion(ctx context.Context) error {
	if !db.InTransaction(ctx) {
		return errors.New("group tree version lock requires a transaction")
	}
	if setting.Database.Type.IsSQLite3() {
		return nil // SQLite already holds the writer lock.
	}
	found, err := db.GetEngine(ctx).ID(1).ForUpdate().Get(new(TreeVersion))
	if err != nil {
		return err
	}
	if !found {
		return db.Insert(ctx, &TreeVersion{ID: 1})
	}
	return nil
}

func withVersion(ctx context.Context, write func(context.Context) error) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := raiseVersion(ctx); err != nil {
			return err
		}
		return write(ctx)
	})
}

// ReloadIfChanged reloads the cache when the committed version differs from the loaded version.
func ReloadIfChanged(ctx context.Context) (bool, error) {
	if db.InTransaction(ctx) {
		return false, nil
	}
	v, err := readVersion(ctx)
	if err != nil || v == loadedVersion.Load() {
		return false, err
	}
	return true, Load(ctx)
}

// StartReloadLoop starts polling for committed changes until the server shuts down.
func StartReloadLoop(_ context.Context) error {
	go graceful.GetManager().RunWithShutdownContext(reloadLoop)
	return nil
}

func reloadLoop(ctx context.Context) {
	ticker := time.NewTicker(reloadTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := ReloadIfChanged(ctx); err != nil {
				log.Error("slithub group tree: reload failed")
			}
		}
	}
}
