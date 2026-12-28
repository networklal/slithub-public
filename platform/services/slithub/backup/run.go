// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gitea.dev/models/db"
	backup_model "gitea.dev/models/slithub/backup"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/graceful"
	"gitea.dev/modules/log"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_obs "gitea.dev/services/slithub/obs"
)

// nameRe matches a snapshot directory name; retention touches no other name (D11).
var nameRe = regexp.MustCompile(`^\d{8}-\d{6}$`)

// maxRemoteError is the number of runes of the text of a remote target that a run keeps (A-50).
const maxRemoteError = 1000

func snapshotName(t time.Time) string { return t.UTC().Format(nameLayout) }

func doerID(u *user_model.User) int64 {
	if u == nil || u.ID <= 0 {
		return 0
	}
	return u.ID
}

// IsSkipped reports whether err is the refusal of a start while another backup runs (D3).
func IsSkipped(err error) bool {
	e, ok := AsError(err)
	return ok && e.Rule == "running"
}

// begin inserts the running row, or a skipped row when another run holds the slot (D3).
func begin(ctx context.Context, doer *user_model.User, trigger string, now time.Time) (*backup_model.Run, error) {
	slot := int64(1)
	r := &backup_model.Run{
		Trigger: trigger, Status: backup_model.StatusRunning, RunningSlot: &slot, DoerID: doerID(doer),
		StartedUnix: now.Unix(), Snapshot: snapshotName(now),
	}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := backup_model.Insert(ctx, r); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRun, audit.ScopeSystem(), nil, map[string]any{"run_id": r.ID, "trigger": trigger, "status": backup_model.StatusRunning})
	})
	if err == nil {
		return r, nil
	}
	cur, has, qerr := backup_model.Running(ctx)
	if qerr != nil || !has {
		return nil, err
	}
	s := &backup_model.Run{
		Trigger: trigger, Status: backup_model.StatusSkipped, DoerID: doerID(doer), StartedUnix: now.Unix(), FinishedUnix: now.Unix(),
		Error: fmt.Sprintf("skipped: another backup was in progress (run %d)", cur.ID),
	}
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := backup_model.Insert(ctx, s); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRun, audit.ScopeSystem(), nil, map[string]any{"run_id": s.ID, "trigger": trigger, "status": backup_model.StatusSkipped})
	}); err != nil {
		return nil, err
	}
	return s, &Error{http.StatusConflict, "running", fmt.Sprintf("another backup was in progress (run %d); this start is recorded as skipped", cur.ID)}
}

// Start starts a backup of trigger console, api or schedule (contract S38 4.2): it returns the running row at once
// and the snapshot runs in the background; a start while another runs returns the skipped row and a 409 Error.
func Start(ctx context.Context, doer *user_model.User, trigger string) (*backup_model.Run, error) {
	if trigger != backup_model.TriggerSchedule {
		if err := authorize(ctx, doer); err != nil {
			return nil, err
		}
	}
	r, err := begin(ctx, doer, trigger, time.Now())
	if err != nil {
		return r, err
	}
	go execute(graceful.GetManager().ShutdownContext(), r, doer)
	return r, nil
}

// Test seams of execute (X16f 4.6).
var (
	snapshotFn = snapshot
	finishFn   = backup_model.Finish
)

// execute runs the snapshot of r, stores its end and prunes (4.2, 4.8). A panic of the run is recovered and stored
// as a failed run; a failed end write is retried once and then frees the slot (X16f 4.6).
func execute(ctx context.Context, r *backup_model.Run, actor *user_model.User) {
	start := time.Now()
	stored := false
	defer func() {
		if v := recover(); v != nil {
			log.Error("slithub backup: run %d panicked: %v\n%s", r.ID, v, log.Stack(2))
			if !stored {
				r.Status, r.Error, r.FinishedUnix = backup_model.StatusFailed, fmt.Sprintf("panic: %v", v), time.Now().Unix()
				storeEnd(ctx, r)
			}
		}
	}()
	vol := VolumePath()
	if err := snapshotFn(ctx, r, vol); err != nil {
		r.Status, r.Error = backup_model.StatusFailed, err.Error()
	} else if err := sendRemote(ctx, actor, r.Snapshot, filepath.Join(vol, r.Snapshot)); err != nil { // BR-ADMIN-06-008
		r.Status, r.Error = backup_model.StatusFailed, "the snapshot is complete on the backup volume but was not sent to the remote target: "+
			util.TruncateRunes(strings.ToValidUTF8(strings.ReplaceAll(err.Error(), "\x00", ""), "?"), maxRemoteError) // the peer wrote a part of it
	} else {
		r.Status = backup_model.StatusSuccess
	}
	r.FinishedUnix = time.Now().Unix()
	storeEnd(ctx, r)
	stored = true
	slithub_obs.JobLine("slithub_backup", r.Status, start)
	if err := Prune(ctx, actor, time.Now()); err != nil {
		log.Error("slithub backup: retention: %v", err)
	}
}

// storeEnd writes the end of r: one retry, then the slot is freed with status failed (X16f 4.6).
func storeEnd(ctx context.Context, r *backup_model.Run) {
	err := finishFn(ctx, r)
	if err == nil {
		return
	}
	log.Error("slithub backup: finish run %d: %v", r.ID, err)
	if err = finishFn(ctx, r); err == nil {
		return
	}
	log.Error("slithub backup: finish run %d, retry: %v", r.ID, err)
	if ferr := backup_model.FreeSlot(ctx, r.ID, "finish: "+err.Error()); ferr != nil {
		log.Error("slithub backup: free slot of run %d: %v", r.ID, ferr)
	}
}

// snapshot writes <volume>/.<name>.partial and renames it to <volume>/<name> (4.2).
func snapshot(ctx context.Context, r *backup_model.Run, volume string) error {
	if err := os.MkdirAll(volume, dirMode); err != nil {
		return err
	}
	if err := checkCase(volume); err != nil { // BR-ADMIN-06-008: also the default volume and one mounted anew
		return err
	}
	prevRoot, prev := previousManifest(volume)
	partial := filepath.Join(volume, "."+r.Snapshot+".partial")
	_ = os.RemoveAll(partial)
	if err := os.Mkdir(partial, dirMode); err != nil {
		return err
	}
	m, sum, err := Write(ctx, &dirSink{root: partial, prevRoot: prevRoot, prev: prev}, r.Trigger, volume)
	if err != nil {
		_ = os.RemoveAll(partial)
		return err
	}
	name := r.Snapshot
	for {
		if _, err := os.Stat(filepath.Join(volume, name)); errors.Is(err, fs.ErrNotExist) {
			break
		}
		t, err := time.ParseInLocation(nameLayout, name, time.UTC)
		if err != nil {
			return err
		}
		name = snapshotName(t.Add(time.Second)) // a run that started in the same second as the previous one
	}
	if err := os.Rename(partial, filepath.Join(volume, name)); err != nil {
		_ = os.RemoveAll(partial)
		return err
	}
	if name != r.Snapshot {
		r.Snapshot = name
		if err := backup_model.SetSnapshot(ctx, r.ID, name); err != nil {
			return err
		}
	}
	r.Size, r.ManifestSHA256 = m.size(), sum
	return nil
}
