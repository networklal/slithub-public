// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

// Remote target of the built-in backup (BR-ADMIN-06-008, contract W19-BACKUP).

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/storage"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

const (
	// remoteSection has no dot: a key missing in [storage.backup] would be read from [storage] (D2).
	remoteSection = "slithub_backup"
	remoteTimeout = 24 * time.Hour // robustness bound of one transfer (A-50)
	sseS3         = "s3"
	sseNone       = "none"
	// maxRemoteObjects ends the listing of a target that never stops answering (A-50).
	maxRemoteObjects = 100_000
)

// newRemote is a test seam. storage.NewStorage is not used: it has no context with a deadline.
var newRemote = storage.NewMinioStorage

// RemoteInfo is what the page shows of the target; it has no field for a credential (D3).
type RemoteInfo struct {
	Endpoint, Bucket, Prefix, Encryption string
}

func remoteRefusal(format string, args ...any) error {
	return &Error{http.StatusUnprocessableEntity, "remote", "[" + remoteSection + "] " + fmt.Sprintf(format, args...)}
}

// remoteConfig reads [slithub_backup] of app.ini; nil means that no target is set. A refusal names keys, never values.
func remoteConfig() (*setting.Storage, error) {
	if setting.CfgProvider == nil {
		return nil, nil
	}
	sec := setting.CfgProvider.Section(remoteSection)
	switch sec.Key("STORAGE_TYPE").String() {
	case "":
		return nil, nil
	case string(setting.MinioStorageType):
	default:
		return nil, remoteRefusal("STORAGE_TYPE: only minio is supported here; a local directory is set as the backup volume")
	}
	st := &setting.Storage{Type: setting.MinioStorageType}
	c := &st.MinioConfig
	if err := sec.MapTo(c); err != nil {
		return nil, remoteRefusal("cannot be read")
	}
	for _, k := range []struct{ name, value string }{
		{"MINIO_ENDPOINT", c.Endpoint}, {"MINIO_BUCKET", c.Bucket},
		{"MINIO_ACCESS_KEY_ID", c.AccessKeyID}, {"MINIO_SECRET_ACCESS_KEY", c.SecretAccessKey},
	} {
		if k.value == "" { // the client would look for other credentials in the environment and on a metadata server
			return nil, remoteRefusal("%s is empty", k.name)
		}
	}
	sse := sec.Key("SLITHUB_SSE").String()
	if sse != sseS3 && sse != sseNone {
		return nil, remoteRefusal("SLITHUB_SSE must be %s or %s", sseS3, sseNone)
	}
	c.UseSSL, c.InsecureSkipVerify, c.SlithubSSE = true, false, sse == sseS3 // D4: verified TLS, always
	if c.BasePath == "" {
		c.BasePath = "backup/"
	}
	return st, nil
}

// Remote describes the target without opening a connection; nil when none is set.
func Remote() (*RemoteInfo, error) {
	st, err := remoteConfig()
	if st == nil {
		return nil, err
	}
	c := st.MinioConfig
	return &RemoteInfo{c.Endpoint, c.Bucket, c.BasePath, util.Iif(c.SlithubSSE, sseS3, sseNone)}, nil
}

// stillOn reads the outbound switch without a log line while it is on; the refusal is logged and counted.
func stillOn(ctx context.Context, host string) error {
	if egress.DestBackup.On() {
		return nil
	}
	return egress.DestBackup.Check(ctx, host)
}

// switchWriter stops an upload when the switch is switched off; its first error stays.
type switchWriter struct {
	ctx  context.Context
	host string
	w    io.Writer
	err  error
}

func (s *switchWriter) Write(p []byte) (n int, _ error) {
	if s.err == nil {
		s.err = stillOn(s.ctx, s.host)
	}
	if s.err == nil {
		n, s.err = s.w.Write(p)
	}
	return n, s.err
}

// zipDir writes the snapshot directory dir as a zip archive into w.
func zipDir(ctx context.Context, w io.Writer, dir string) error {
	z, err := newZipSink(ctx, w)
	if err != nil {
		return err
	}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			return z.Dir(filepath.ToSlash(rel))
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		return z.File(filepath.ToSlash(rel), f, info)
	})
	if cerr := z.Close(); err == nil { // always: the goroutine of the archiver ends only here
		err = cerr
	}
	return err
}

// sendRemote sends the snapshot directory dir as <prefix>/<name>.zip and then applies the retention at the target.
// Without a target it does nothing.
func sendRemote(ctx context.Context, actor *user_model.User, name, dir string) error {
	st, err := remoteConfig()
	if st == nil {
		return err
	}
	host := st.MinioConfig.Endpoint
	if err := egress.DestBackup.Check(ctx, host); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, remoteTimeout)
	defer cancel()
	obj, err := newRemote(ctx, st)
	if err != nil {
		return err
	}
	// shortcut: an S3 archive ends at about 160 GB (10,000 parts of 16 MiB), where the client stores it cut and reports
	// success; the run then fails and the object is removed. Give the client a larger part size when a snapshot comes near.
	done := make(chan error, 1) // the end of the callback: SaveFrom drops its error when Save returns nil
	err = storage.SaveFrom(obj, name+".zip", func(w io.Writer) (err error) {
		defer func() { done <- err }()
		sw := &switchWriter{ctx: ctx, host: host, w: w}
		err = zipDir(ctx, sw, dir)
		if err == nil {
			err = sw.err // the zip writer flushes in Close; do not depend on it to report a failed write
		}
		if err != nil {
			// %v: the client must never see io.EOF or io.ErrUnexpectedEOF, which would store a cut archive as complete
			return fmt.Errorf("write the archive: %v", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	// SaveFrom has closed the pipe, so a callback that the storage did not read to the end fails now
	if err = <-done; err != nil {
		cerr := stillOn(ctx, host)
		if cerr == nil {
			cerr = obj.Delete(name + ".zip")
		}
		if cerr != nil {
			return fmt.Errorf("the target stored a cut archive %s.zip, which is still at the target (%w): %w", name, cerr, err)
		}
		return fmt.Errorf("the target stored only a part of the archive, which was removed: %w", err)
	}
	if err := pruneRemote(ctx, actor, obj, host, name, time.Now()); err != nil {
		log.Error("slithub backup: retention at the remote target: %.300q", err.Error())
	}
	return nil
}

// remoteArchives lists the archives directly below the prefix by snapshot name, newest first.
func remoteArchives(obj storage.ObjectStorage) ([]string, error) {
	var names []string
	listed := 0
	err := obj.IterateObjects("", func(p string, _ storage.Object) error {
		if listed++; listed > maxRemoteObjects {
			return fmt.Errorf("the target lists more than %d objects below the prefix", maxRemoteObjects)
		}
		if n, ok := strings.CutSuffix(p, ".zip"); ok && nameRe.MatchString(n) {
			names = append(names, n)
		}
		return nil
	})
	slices.Sort(names)
	slices.Reverse(names)
	return names, err
}

// pruneRemote removes the archives whose name time is older than now minus backup.keep_time, never sent.
func pruneRemote(ctx context.Context, actor *user_model.User, obj storage.ObjectStorage, host, sent string, now time.Time) error {
	if err := stillOn(ctx, host); err != nil {
		return err
	}
	keep, err := registry.ParseBackupKeepTime(registry.String(registry.KeyBackupKeepTime, instance))
	if err != nil {
		return err
	}
	names, err := remoteArchives(obj)
	if err != nil {
		return err
	}
	cut := now.Add(-keep)
	for _, name := range names {
		t, err := time.ParseInLocation(nameLayout, name, time.UTC)
		if err != nil || name == sent || !t.Before(cut) {
			continue
		}
		if err := stillOn(ctx, host); err != nil {
			return err
		}
		if err := obj.Delete(name + ".zip"); err != nil {
			return err
		}
		if err := db.WithTx(ctx, func(ctx context.Context) error {
			return slithub_audit.RecordTx(ctx, actor, ActionDelete, audit.ScopeSystem(), map[string]any{"snapshot": name, "target": "remote"}, nil)
		}); err != nil {
			return err
		}
	}
	return nil
}

// FetchRemote writes the archive name of the target to path, which must not exist. It is a command of the operator: it
// sends no data of the instance, needs no database and does not read the outbound switch (D6).
func FetchRemote(ctx context.Context, name, path string, out io.Writer) error {
	st, err := remoteConfig()
	if err != nil {
		return err
	}
	if st == nil {
		return &Error{http.StatusUnprocessableEntity, "remote", "no remote target is set"}
	}
	ctx, cancel := context.WithTimeout(ctx, remoteTimeout)
	defer cancel()
	obj, err := newRemote(ctx, st)
	if err != nil {
		return err
	}
	names, err := remoteArchives(obj)
	if err != nil {
		return err
	}
	if !slices.Contains(names, name) {
		holds := "it holds none"
		if len(names) > 0 {
			holds = "it holds: " + strings.Join(names, ", ")
		}
		return &Error{http.StatusNotFound, "remote", "the target holds no archive " + name + "; " + holds}
	}
	size, err := fetchObject(obj, name+".zip", path)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "fetched %s.zip to %s (%s)\n", name, path, util.FormatByteSize(size))
	return nil
}

// fetchObject copies one object into the new file path; on an error the file does not stay.
func fetchObject(obj storage.ObjectStorage, key, path string) (size int64, err error) {
	src, err := obj.Open(key)
	if err != nil {
		return 0, err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return 0, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return 0, err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	if size, err = io.Copy(f, src); err == nil && size != info.Size() {
		err = fmt.Errorf("fetched %d of %d bytes of %s", size, info.Size(), key)
	}
	return size, err
}
