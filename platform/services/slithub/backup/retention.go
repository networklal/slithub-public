// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"gitea.dev/models/db"
	backup_model "gitea.dev/models/slithub/backup"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// Prune removes, in the volume only, the snapshot directories whose name time is older than now minus
// backup.keep_time, never the newest complete one (D11, contract S38 4.8); actor is the actor of the run that triggered it.
func Prune(ctx context.Context, actor *user_model.User, now time.Time) error {
	keep, err := registry.ParseBackupKeepTime(registry.String(registry.KeyBackupKeepTime, instance))
	if err != nil {
		return err
	}
	volume := VolumePath()
	entries, err := os.ReadDir(volume)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	cut := now.Add(-keep)
	newest, _ := previousManifest(volume)
	for _, e := range entries {
		if !e.IsDir() || !nameRe.MatchString(e.Name()) || filepath.Join(volume, e.Name()) == newest {
			continue
		}
		t, err := time.ParseInLocation(nameLayout, e.Name(), time.UTC)
		if err != nil || !t.Before(cut) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(volume, e.Name())); err != nil {
			return err
		}
		name := e.Name()
		if err := db.WithTx(ctx, func(ctx context.Context) error {
			if err := backup_model.MarkRemoved(ctx, name, now.Unix()); err != nil {
				return err
			}
			return slithub_audit.RecordTx(ctx, actor, ActionDelete, audit.ScopeSystem(), map[string]any{"snapshot": name}, nil)
		}); err != nil {
			return err
		}
	}
	return nil
}
