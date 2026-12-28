// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	audit_model "gitea.dev/models/audit"
	backup_model "gitea.dev/models/slithub/backup"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_obs "gitea.dev/services/slithub/obs"
)

// maxSnapshotPath mirrors VARCHAR(255) of slithub_backup_run.snapshot (A-50, X16f 4.6).
const maxSnapshotPath = 255

// RunCommand is gitea backup -f <path> (contract S38 4.6): the lock and rows of 4.2 with trigger command, the
// zip sink, one output line per data type and per secrets source (names only). No retention.
func RunCommand(ctx context.Context, path string, out io.Writer) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if len(abs) > maxSnapshotPath {
		return &Error{Status: 0, Rule: "file", Message: "the archive path is longer than 255 bytes"}
	}
	if exist, _ := util.IsExist(abs); exist {
		return &Error{Status: 0, Rule: "file", Message: abs + " exists"}
	}
	ctx = audit.WithOrigin(ctx, audit_model.OriginCLI)
	actor := user_model.NewCliUser()
	start := time.Now()
	r, err := begin(ctx, actor, backup_model.TriggerCommand, start)
	if err != nil {
		return err
	}
	r.Snapshot = abs
	m, sum, err := writeZip(ctx, abs)
	r.FinishedUnix = time.Now().Unix()
	if err != nil {
		_ = os.Remove(abs)
		r.Status, r.Error = backup_model.StatusFailed, err.Error()
	} else {
		r.Status, r.Size, r.ManifestSHA256 = backup_model.StatusSuccess, m.size(), sum
	}
	if ferr := backup_model.Finish(context.WithoutCancel(ctx), r); ferr != nil && err == nil {
		err = ferr
	}
	slithub_obs.JobLine("slithub_backup", r.Status, start)
	if err != nil {
		return err
	}
	for _, d := range m.DataTypes {
		_, _ = fmt.Fprintf(out, "data type %s: %s\n", d.Name, d.State)
	}
	_, _ = fmt.Fprintln(out, "configuration file: app.ini -> config/app.ini")
	for _, s := range m.SecretsSources {
		_, _ = fmt.Fprintln(out, secretLine(s))
	}
	st, err := os.Stat(abs)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "backup written: %s (%s)\n", abs, util.FormatByteSize(st.Size()))
	return nil
}

func secretLine(s SecretSource) string {
	if s.Source == "app.ini" {
		return fmt.Sprintf("secrets source: [%s] %s in app.ini", s.Section, s.Key)
	}
	from := s.origin
	if from == "" {
		from = s.Path
	}
	return fmt.Sprintf("secrets source: [%s] %s from file %s -> %s", s.Section, s.Key, from, s.Path)
}

func writeZip(ctx context.Context, abs string) (*Manifest, string, error) {
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	z, err := newZipSink(ctx, f)
	if err != nil {
		return nil, "", err
	}
	m, sum, err := Write(ctx, z, backup_model.TriggerCommand, VolumePath())
	if cerr := z.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, "", err
	}
	return m, sum, f.Close()
}
