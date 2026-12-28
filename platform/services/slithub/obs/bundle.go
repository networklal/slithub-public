// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package obs

import (
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	obs_model "gitea.dev/models/slithub/obs"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/logfmt"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/expfmt"
	"golang.org/x/time/rate"
)

// Unit and robustness constants of the bundle (A-50).
const (
	kib          = 1024
	daySeconds   = 24 * 3600
	bundleChunk  = 64 * kib   // bytes per limiter reservation; the rate entry's minimum is 64 KiB/s
	maxLineBytes = 1024 * kib // longest log line copied into a bundle
	dirMode      = 0o700      // /data/support
	fileMode     = 0o600      // the bundle file
	kindStandard = "standard" // web and command line
	kindExtended = "extended" // command line only
	coreDumps    = "none"     // the bundle never holds core dumps (D13)
	bundleSubdir = "support"  // next to the data path: /data/support
	bundlePrefix = "slithub-support-"
)

var (
	// ErrExtendedCLIOnly refuses an extended bundle from the admin interface (BR-ADMIN-07-019 #5).
	ErrExtendedCLIOnly = errors.New("rule extended_cli_only: an extended bundle is created with the command gitea support-bundle --extended")
	// ErrBusy refuses a second bundle while one is being written (409).
	ErrBusy = errors.New("rule busy: a support bundle is being generated")

	bundleLock sync.Mutex

	secretIniKey = regexp.MustCompile(`(?i)passw|secret|token|key|uri|dsn`)
	iniLine      = regexp.MustCompile(`^(\s*[^=;#\[][^=]*?)\s*=`)
)

// DaysError is a days value outside 1..bundle.max_days (422).
type DaysError struct{ Max int64 }

func (e DaysError) Error() string {
	return fmt.Sprintf("rule days: days must be between 1 and %d", e.Max)
}

// CheckBundle validates a request before any byte is written: extended is refused (the command line calls it
// with standard), days 0 means the kind's default, else 1..bundle.max_days.
func CheckBundle(kind string, days int) error {
	if kind == kindExtended {
		return ErrExtendedCLIOnly
	}
	if maxDays := limit("bundle.max_days"); days < 0 || int64(days) > maxDays {
		return DaysError{Max: maxDays}
	}
	return nil
}

// Acquire takes the single-flight lock of bundle generation; false while another bundle runs.
func Acquire() (func(), bool) {
	if !bundleLock.TryLock() {
		return nil, false
	}
	return bundleLock.Unlock, true
}

func defaultDays(kind string, days int) int {
	if days > 0 {
		return days
	}
	if kind == kindExtended {
		return int(limit("bundle.extended_days"))
	}
	return int(limit("bundle.standard_days"))
}

func newLimiter(kibPerSecond int64) *rate.Limiter {
	return rate.NewLimiter(rate.Limit(kibPerSecond*kib), bundleChunk)
}

// pacedReader waits on the limiter for every byte it returns (D13).
type pacedReader struct {
	ctx context.Context
	r   io.Reader
	lim *rate.Limiter
}

func (p *pacedReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b[:min(len(b), bundleChunk)])
	if n > 0 {
		if werr := p.lim.WaitN(p.ctx, n); werr != nil {
			return n, werr
		}
	}
	return n, err
}

type countWriter struct {
	w io.Writer
	n *int64
}

func (c countWriter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	*c.n += int64(n)
	return n, err
}

type bundle struct {
	ctx   context.Context
	zw    *zip.Writer
	lim   *rate.Limiter
	files []string
	bytes int64
}

func (b *bundle) create(name string) (io.Writer, error) {
	w, err := b.zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Now()})
	if err != nil {
		return nil, err
	}
	b.files = append(b.files, name)
	return countWriter{w, &b.bytes}, nil
}

func (b *bundle) json(name string, v any) error {
	w, err := b.create(name)
	if err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(v)
}

// logFile copies a log file line by line through Redact, paced; a .gz file is decompressed first.
func (b *bundle) logFile(name, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = &pacedReader{ctx: b.ctx, r: f, lim: b.lim}
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return err
		}
		defer gz.Close()
		r, name = gz, strings.TrimSuffix(name, ".gz")
	}
	w, err := b.create(name)
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, bundleChunk), maxLineBytes)
	for sc.Scan() {
		if _, err := io.WriteString(w, logfmt.Redact(sc.Text())+"\n"); err != nil {
			return err
		}
	}
	return sc.Err()
}

// RedactIni removes the values of app.ini keys that may hold a secret and redacts the rest (D14).
func RedactIni(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if m := iniLine.FindStringSubmatch(l); m != nil && secretIniKey.MatchString(m[1]) {
			lines[i] = strings.TrimSpace(m[1]) + " = [removed]"
		} else {
			lines[i] = logfmt.Redact(l)
		}
	}
	return strings.Join(lines, "\n")
}

// isCurrentLog and rotatedOf name the files a bundle may hold: never audit.log, current files of ViewFiles, and
// rotated files of them (<file>.<date>.<n>[.gz]).
func rotatedOf(name string) bool {
	for _, f := range ViewFiles {
		if strings.HasPrefix(name, f+".") {
			return true
		}
	}
	return false
}

// WriteBundle appends the slithub files of a support bundle to zw (C5 4.7) and records support_bundle_create; a doer
// that is neither administrator nor CLI user gets util.ErrNotExist and nothing is written (X10-17).
func WriteBundle(ctx context.Context, doer *user_model.User, zw *zip.Writer, kind string, days int) error {
	if doer == nil || (!doer.IsAdmin && doer.ID != user_model.CliUserID) { // S12 point 4: administrator or CLI only
		return util.ErrNotExist
	}
	days = defaultDays(kind, days)
	rateKiB := limit("bundle.rate_kib_per_second")
	b := &bundle{ctx: ctx, zw: zw, lim: newLimiter(rateKiB)}
	cutoff := time.Now().Add(-time.Duration(days) * daySeconds * time.Second)
	entries, _ := os.ReadDir(setting.Log.RootPath)
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || e.IsDir() || info.ModTime().Before(cutoff) {
			continue
		}
		name := e.Name()
		switch {
		case slices.Contains(ViewFiles, name):
			err = b.logFile("logs/"+name, filepath.Join(setting.Log.RootPath, name))
		case kind == kindExtended && rotatedOf(name):
			err = b.logFile("logs/rotated/"+name, filepath.Join(setting.Log.RootPath, name))
		}
		if err != nil {
			return err
		}
	}
	if ini, err := os.ReadFile(setting.CustomConf); err == nil {
		w, err := b.create("config/app.ini")
		if err != nil {
			return err
		}
		if _, err := io.WriteString(w, RedactIni(string(ini))); err != nil {
			return err
		}
	}
	health := map[string]string{"status": "pass", "database": "pass"}
	if _, err := db.GetEngine(ctx).Exec("SELECT 1"); err != nil {
		health["status"], health["database"] = "fail", "fail"
	}
	if err := b.json("health.json", health); err != nil {
		return err
	}
	if err := b.metrics(); err != nil {
		return err
	}
	alerts, err := obs_model.AlertsSince(ctx, cutoff.Unix())
	if err != nil {
		return err
	}
	if err := b.json("alerts.json", alerts); err != nil {
		return err
	}
	settings := map[string]any{}
	for _, e := range registry.Entries() {
		if e.AllowsScope(registry.ScopeInstance) {
			settings[e.Key] = registry.Resolve(e.Key, instance()).Value
		}
	}
	if err := b.json("settings.json", settings); err != nil {
		return err
	}
	if kind == kindExtended {
		if err := b.disk(); err != nil {
			return err
		}
	}
	host, _ := os.Hostname()
	if err := b.json("manifest.json", map[string]any{
		"kind": kind, "days": days, "created_at": time.Now().UTC().Format(time.RFC3339), "node": host, "gitea_version": setting.AppVer,
		"rate_kib_per_second": rateKiB, "files": b.files, "core_dumps": coreDumps,
	}); err != nil {
		return err
	}
	if err := record(ctx, doer, ActionSupportBundleCreate, audit.ScopeSystem(), map[string]any{"kind": kind, "days": days, "bytes": b.bytes}); err != nil {
		return err
	}
	bundleLine(doer.ID, b.bytes)
	return nil
}

func (b *bundle) metrics() error {
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		return err
	}
	w, err := b.create("metrics.txt")
	if err != nil {
		return err
	}
	for _, mf := range mfs {
		if strings.HasPrefix(mf.GetName(), "slithub_") || strings.HasPrefix(mf.GetName(), "go_") {
			if _, err := expfmt.MetricFamilyToText(w, mf); err != nil {
				return err
			}
		}
	}
	return nil
}

// disk writes the free space of the data and log file systems and the size of each first-level data directory.
func (b *bundle) disk() error {
	w, err := b.create("disk.txt")
	if err != nil {
		return err
	}
	for _, p := range []string{setting.AppDataPath, setting.Log.RootPath} {
		if free, ok := freeMiB(p); ok {
			_, _ = fmt.Fprintf(w, "free %s %d MiB\n", p, free)
		}
	}
	dirs, _ := os.ReadDir(setting.AppDataPath)
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		var size int64
		_ = filepath.WalkDir(filepath.Join(setting.AppDataPath, d.Name()), func(_ string, e fs.DirEntry, err error) error {
			if err == nil && !e.IsDir() {
				if info, err := e.Info(); err == nil {
					size += info.Size()
				}
			}
			return nil
		})
		_, _ = fmt.Fprintf(w, "size %s %d bytes\n", d.Name(), size)
	}
	return nil
}

// WriteBundleFile writes a bundle file for gitea support-bundle (C5 4.7) and returns the status line.
func WriteBundleFile(ctx context.Context, extended bool, days int, output string) (string, error) {
	if err := CheckBundle(kindStandard, days); err != nil {
		return "", err
	}
	release, ok := Acquire()
	if !ok {
		return "", ErrBusy
	}
	defer release()
	kind := kindStandard
	if extended {
		kind = kindExtended
	}
	if output == "" {
		name := bundlePrefix + time.Now().UTC().Format("20060102-150405") + ".zip"
		output = filepath.Join(filepath.Dir(setting.AppDataPath), bundleSubdir, name)
		if err := os.MkdirAll(filepath.Dir(output), dirMode); errors.Is(err, fs.ErrPermission) {
			// the image's /data is owned by root, so the git user may not create /data/support: use the temp directory
			output = filepath.Join(os.TempDir(), name)
		}
	}
	if err := os.MkdirAll(filepath.Dir(output), dirMode); err != nil {
		return "", err
	}
	f, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return "", err
	}
	zw := zip.NewWriter(f)
	ctx = audit.WithOrigin(ctx, audit_model.OriginCLI)
	err = WriteBundle(ctx, user_model.NewCliUser(), zw, kind, days)
	if cerr := zw.Close(); err == nil {
		err = cerr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	st, err := os.Stat(output)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("support bundle written: %s (%d bytes)", output, st.Size()), nil
}
