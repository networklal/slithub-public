// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"context"
	"crypto/rand"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"gitea.dev/models/db"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// Settings are the stored values ("" when a key is unset) and the effective volume (contract S38 4.1).
type Settings struct {
	VolumePath, EffectiveVolumePath, Schedule, KeepTime string
}

// Input is a change: nil leaves a key, "" unsets it.
type Input struct {
	VolumePath, Schedule, KeepTime *string
}

func defaultVolume() string { return filepath.Join(setting.AppDataPath, "backups") }

// VolumePath is the effective backup volume (D1).
func VolumePath() string {
	if v := registry.String(registry.KeyBackupVolumePath, instance); v != "" {
		return v
	}
	return defaultVolume()
}

func stored(key string) string {
	if c := registry.Resolve(key, instance).Current; c != nil {
		s, _ := c.Value.(string)
		return s
	}
	return ""
}

// Get returns the stored and effective values.
func Get() Settings {
	return Settings{
		VolumePath: stored(registry.KeyBackupVolumePath), EffectiveVolumePath: VolumePath(),
		Schedule: stored(registry.KeyBackupSchedule), KeepTime: stored(registry.KeyBackupKeepTime),
	}
}

func (s Settings) audit() map[string]string {
	return map[string]string{"volume_path": s.VolumePath, "schedule": s.Schedule, "keep_time": s.KeepTime}
}

// probeMu: a save and a run of the web process can probe one directory at once.
var probeMu sync.Mutex

// checkCase refuses a directory on a file system that ignores case, where two files whose names differ only in case
// become one (BR-ADMIN-06-008). Every failed step is an error.
func checkCase(dir string) error {
	probeMu.Lock()
	defer probeMu.Unlock()
	probe := filepath.Join(dir, ".slithub-probe")
	if err := os.Remove(probe); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(probe, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(probe) }()
	text := rand.Text()
	_, err = f.WriteString(text)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	got, err := os.ReadFile(filepath.Join(dir, ".SLITHUB-PROBE"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	case string(got) == text:
		return &Error{http.StatusUnprocessableEntity, "case", "the file system of " + dir + " does not tell upper case from lower case; a backup target needs a case-sensitive file system"}
	}
	return nil
}

// SetConfig stores the changed settings through F3 and records backup_config_set in the same transaction.
// An empty field, and a volume equal to the effective default, unset the key (A-88).
func SetConfig(ctx context.Context, doer *user_model.User, in Input) error {
	if err := authorize(ctx, doer); err != nil {
		return err
	}
	before := Get()
	values := map[string]any{}
	var unset []string
	apply := func(key string, p *string, cur string, isDefault func(string) bool) {
		if p == nil {
			return
		}
		v := strings.TrimSpace(*p)
		if v == "" || isDefault(v) {
			if cur != "" {
				unset = append(unset, key)
			}
			return
		}
		if v != cur {
			values[key] = v
		}
	}
	never := func(string) bool { return false }
	apply(registry.KeyBackupVolumePath, in.VolumePath, before.VolumePath, func(v string) bool { return filepath.Clean(v) == defaultVolume() })
	apply(registry.KeyBackupSchedule, in.Schedule, before.Schedule, never)
	apply(registry.KeyBackupKeepTime, in.KeepTime, before.KeepTime, never)
	if len(values) == 0 && len(unset) == 0 {
		return nil
	}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_setting.SetManyAs(ctx, doer, slithub_setting.ScopeInstance(), values, unset); err != nil {
			return err
		}
		// BR-ADMIN-06-008: only the case refusal stops the save; a volume that cannot be probed fails its run instead
		if v, ok := values[registry.KeyBackupVolumePath].(string); ok && os.MkdirAll(v, dirMode) == nil {
			if e, ok := AsError(checkCase(v)); ok && e.Rule == "case" {
				return e
			}
		}
		return slithub_audit.RecordTx(ctx, doer, ActionConfigSet, audit.ScopeSystem(), before.audit(), Get().audit())
	})
	if lerr := slithub_setting_model.Load(ctx); lerr != nil {
		log.Error("slithub backup: reload settings: %v", lerr)
	}
	return refusal(err)
}
