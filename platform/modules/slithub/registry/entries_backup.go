// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"errors"
	"io/fs"
	"math"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gitea.dev/modules/setting"

	"github.com/robfig/cron/v3"
)

// Built-in backup keys (contract S38 section 3).
const (
	KeyBackupVolumePath = "backup.volume_path"
	KeyBackupSchedule   = "backup.schedule"
	KeyBackupKeepTime   = "backup.keep_time"
)

// minBackupKeep is the shortest keep time (D11): a smaller value would remove the snapshot just written.
const minBackupKeep = time.Hour

// maxBackupKeepDays is the largest whole day count that fits time.Duration; not an operator limit (A-50, X16f 4.1).
const maxBackupKeepDays = math.MaxInt64 / int64(24*time.Hour)

// UnitBackup is the Unit of the backup entries: they are written only through the backup service (D-166, X16f 4.8).
const UnitBackup = "backup"

var backupDaysRe = regexp.MustCompile(`^(\d+)d$`)

// ParseBackupKeepTime parses "<n>d" or a Go duration of at least one hour (D11).
func ParseBackupKeepTime(s string) (time.Duration, error) {
	var d time.Duration
	if m := backupDaysRe.FindStringSubmatch(s); m != nil {
		n, err := strconv.ParseInt(m[1], 10, 32)
		if err != nil {
			return 0, err
		}
		if n > maxBackupKeepDays {
			return 0, errors.New("above the largest keep time")
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, err
		}
	}
	if d < minBackupKeep {
		return 0, errors.New("below the minimum")
	}
	return d, nil
}

// Within reports whether p is parent or a path below it.
func Within(parent, p string) bool {
	rel, err := filepath.Rel(filepath.Clean(parent), filepath.Clean(p))
	return err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))))
}

func checkBackupVolume(v any) error {
	s := v.(string)
	if s == "" {
		return nil
	}
	c := filepath.Clean(s)
	if s != c {
		return errors.New(`rule volume: backup.volume_path must be a clean absolute path (no "..", no doubled or trailing slash)`)
	}
	if !volumeOutsideData(c, setting.AppDataPath, setting.RepoRootPath) {
		return errVolumeData
	}
	r := resolve(c)
	if !volumeOutsideData(r, resolveRoot(setting.AppDataPath), resolveRoot(setting.RepoRootPath)) {
		return errVolumeData
	}
	for _, root := range servedRoots() {
		if rr := resolveRoot(root.path); rr != "" && Within(rr, r) {
			return errors.New("rule volume: backup.volume_path must not lie in a directory the platform serves or stores data in (" + root.kind + ")")
		}
	}
	return nil
}

var errVolumeData = errors.New("rule volume: backup.volume_path must be an absolute path outside the repositories and not the data directory itself")

// volumeOutsideData holds the S38 rules: absolute, not /, not the data directory or a parent, not inside the repositories.
func volumeOutsideData(c, appData, repoRoot string) bool {
	return filepath.IsAbs(c) && c != "/" && !Within(c, appData) && (repoRoot == "" || !Within(repoRoot, c))
}

type servedRoot struct{ kind, path string }

// servedRoots lists the directories the platform serves or writes data to (X15-02, D-139).
func servedRoots() []servedRoot {
	roots := []servedRoot{{"log directory", setting.Log.RootPath}}
	if setting.CustomPath != "" {
		roots = append(roots, servedRoot{"public assets", filepath.Join(setting.CustomPath, "public")})
	}
	if setting.StaticRootPath != "" {
		roots = append(roots, servedRoot{"static assets", filepath.Join(setting.StaticRootPath, "public")})
	}
	for _, st := range []struct {
		kind string
		s    *setting.Storage
	}{
		{"LFS", setting.LFS.Storage},
		{"attachments", setting.Attachment.Storage},
		{"packages", setting.Packages.Storage},
		{"avatars", setting.Avatar.Storage},
		{"repository avatars", setting.RepoAvatar.Storage},
		{"repository archives", setting.RepoArchive.Storage},
		{"Actions logs", setting.Actions.LogStorage},
		{"Actions artifacts", setting.Actions.ArtifactStorage},
	} {
		if st.s != nil && st.s.Type == setting.LocalStorageType {
			roots = append(roots, servedRoot{st.kind, st.s.Path})
		}
	}
	return roots
}

// resolveRoot resolves an absolute root; an empty or relative root gives "" (skipped).
func resolveRoot(p string) string {
	if p == "" || !filepath.IsAbs(p) {
		return ""
	}
	return resolve(filepath.Clean(p))
}

// resolve follows symlinks of the nearest existing ancestor of p and joins the missing tail back.
func resolve(p string) string {
	tail := ""
	for cur := p; ; {
		r, err := filepath.EvalSymlinks(cur)
		if err == nil {
			return filepath.Join(r, tail)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return p
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		tail = filepath.Join(filepath.Base(cur), tail)
		cur = parent
	}
}

func checkBackupSchedule(v any) error {
	s := v.(string)
	if s == "" {
		return nil
	}
	if _, err := cron.ParseStandard(s); err != nil {
		return errors.New("rule cron: backup.schedule must be a cron expression or a descriptor such as @daily or @every 1h")
	}
	return nil
}

func checkBackupKeepTime(v any) error {
	if _, err := ParseBackupKeepTime(v.(string)); err != nil {
		return errors.New("rule keep_time: backup.keep_time must be <n>d or a duration such as 36h, at least 1h")
	}
	return nil
}

func backupEntry(key, desc, def string, check func(any) error) *Entry {
	return &Entry{
		Key: key, Unit: UnitBackup, Description: desc, Kind: KindValue, Type: TypeString,
		Default: func() any { return def }, Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true, Check: check,
	}
}

func init() {
	register(
		backupEntry(KeyBackupVolumePath, "Directory of the backup snapshots; empty means <APP_DATA_PATH>/backups (BR-ADMIN-06-007).", "", checkBackupVolume),
		backupEntry(KeyBackupSchedule, "Cron expression or descriptor of the scheduled backup; empty means no schedule (BR-ADMIN-06-009).", "", checkBackupSchedule),
		backupEntry(KeyBackupKeepTime, "How long snapshots are kept: <n>d or a duration such as 36h, at least 1h (BR-ADMIN-06-009).", "7d", checkBackupKeepTime),
	)
}
