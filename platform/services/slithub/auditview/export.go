// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auditview

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/graceful"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/queue"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/csvcell"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_mail "gitea.dev/services/slithub/mail"
)

// exportPageSize is the number of rows one export query reads; an internal robustness constant (A-50), the value of
// services/slithub/audit's unexported exportPageSize.
const exportPageSize = 1000

// Export formats (contract S16 section 2 Reading 002 #4).
const (
	FormatCSV   = "csv"
	FormatJSON  = "json"
	FormatJSONL = "jsonl"
)

// ContentTypes maps an export format to its content type.
var ContentTypes = map[string]string{
	FormatCSV:   "text/csv; charset=utf-8",
	FormatJSON:  "application/json; charset=utf-8",
	FormatJSONL: "application/x-ndjson; charset=utf-8",
}

var exportQueue *queue.WorkerPoolQueue[int64]

var inst = registry.Scope{Kind: registry.ScopeInstance}

// csvHeader is C4 D17: the six columns of the BR-GOV-02-016 rule, then the full v1 projection.
var csvHeader = []string{
	"id", "author", "entity", "target", "action", "created_at",
	"schema_version", "stable_id", "action", "actor.type", "actor.id", "actor.name", "actor_credential",
	"impersonator.type", "impersonator.id", "impersonator.name", "target.type", "target.id", "target.name",
	"scope.type", "scope.id", "scope.name", "origin", "message", "time", "before", "after", "metadata",
	"chain.seq", "chain.prev_hash", "chain.hash",
}

func compact(v any) string {
	if v == nil {
		return ""
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func csvRow(v *structs.AuditEventV1) []string {
	c := csvcell.Cell // every text cell (X10-16); IDs, counts, times, schema version and chain hashes are not text
	t := v.Time.UTC().Format(time.RFC3339)
	id := strconv.FormatInt(v.ID, 10)
	row := []string{id, c(v.Actor.Name), c(v.Scope.Name), c(v.Target.Name), c(v.Action), t, strconv.Itoa(v.SchemaVersion), "",
		c(v.Action), c(v.Actor.Type), strconv.FormatInt(v.Actor.ID, 10), c(v.Actor.Name), c(v.ActorCredential), "", "", "",
		c(v.Target.Type), strconv.FormatInt(v.Target.ID, 10), c(v.Target.Name), c(v.Scope.Type), strconv.FormatInt(v.Scope.ID, 10),
		c(v.Scope.Name), c(v.Origin), c(v.Message), t, c(compact(v.Before)), c(compact(v.After)), "", "", "", ""}
	if v.StableID != nil {
		row[7] = c(*v.StableID)
	}
	if v.Impersonator != nil {
		row[13], row[14], row[15] = c(v.Impersonator.Type), strconv.FormatInt(v.Impersonator.ID, 10), c(v.Impersonator.Name)
	}
	if v.Metadata != nil {
		row[27] = c(compact(v.Metadata))
	}
	if v.Chain != nil {
		row[28], row[29], row[30] = strconv.FormatInt(v.Chain.Seq, 10), v.Chain.PrevHash, v.Chain.Hash
	}
	return row
}

// writeAll writes every matching event in ascending chain seq in the format; it returns the number written.
func writeAll(ctx context.Context, opts *audit_model.EventSearchOptions, format string, w io.Writer) (int64, error) {
	var cw *csv.Writer
	switch format {
	case FormatCSV:
		cw = csv.NewWriter(w)
		if err := cw.Write(csvHeader); err != nil {
			return 0, err
		}
	case FormatJSON:
		if _, err := io.WriteString(w, "["); err != nil {
			return 0, err
		}
	}
	var n, after int64
	for {
		events, chain, err := slithub_audit_model.FindChained(ctx, opts, 0, after, true, exportPageSize, 0)
		if err != nil {
			return n, err
		}
		for _, e := range events {
			v := slithub_audit.ToV1(e, chain[e.ID])
			after = chain[e.ID].Seq
			switch format {
			case FormatCSV:
				err = cw.Write(csvRow(v))
			default:
				var b []byte
				if b, err = json.Marshal(v); err != nil {
					return n, err
				}
				if format == FormatJSON && n > 0 {
					b = append([]byte{','}, b...)
				} else if format == FormatJSONL {
					b = append(b, '\n')
				}
				_, err = w.Write(b)
			}
			if err != nil {
				return n, err
			}
			n++
		}
		if len(events) < exportPageSize {
			break
		}
	}
	switch format {
	case FormatCSV:
		cw.Flush()
		return n, cw.Error()
	case FormatJSON:
		_, err := io.WriteString(w, "]")
		return n, err
	}
	return n, nil
}

// RecordExport writes audit_events_export in its own transaction (R8; contract S16 section 2); format is csv, json,
// jsonl, or for the instance export bodies written outside Export (hook 4) upstream or v1.
func RecordExport(ctx context.Context, doer *user_model.User, f *Filter, format string, count int64) error {
	scope, err := scopeRef(ctx, f)
	if err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTx(ctx, doer, ActionAuditEventsExport, scope, nil,
			map[string]any{"format": format, "count": count, "filter": f})
	})
}

// ErrExportQueueFull: the requester has audit.export_max_queued background exports queued or running (D-62).
var ErrExportQueueFull = errors.New("audit export queue full")

// Export answers an export of the view: at or below audit.export_sync_limit events it calls start with the total and
// writes every event to w, then records audit_events_export; above it queues a background export and returns its ID
// without writing anything.
func Export(ctx context.Context, doer *user_model.User, f *Filter, format string, w io.Writer, start func(total int64)) (int64, error) {
	if _, ok := ContentTypes[format]; !ok {
		return 0, util.NewInvalidArgumentErrorf("rule format: format must be one of csv, json, jsonl")
	}
	opts, err := Resolve(ctx, doer, f)
	if err != nil {
		return 0, err
	}
	total, err := slithub_audit_model.CountChained(ctx, opts)
	if err != nil {
		return 0, err
	}
	if total > SyncLimit() {
		stored := *f
		stored.ActorID = opts.ActorID // the effective actor condition of export time; Download compares it (D-61)
		filter, err := json.Marshal(&stored)
		if err != nil {
			return 0, err
		}
		e := &slithub_audit_model.Export{RequesterID: doer.ID, View: f.View, ScopeID: f.ScopeID, Filter: string(filter), Format: format}
		// count, cap and insert in one transaction under a row lock on the requester, so parallel exports of one
		// requester cannot pass the cap (X11-28)
		if err := db.WithTx(ctx, func(ctx context.Context) error {
			if !setting.Database.Type.IsSQLite3() { // SQLite has one writer per database and no FOR UPDATE
				if _, err := db.GetEngine(ctx).ID(doer.ID).ForUpdate().Get(new(user_model.User)); err != nil {
					return err
				}
			}
			open, err := slithub_audit_model.CountOpenExports(ctx, doer.ID)
			if err != nil {
				return err
			}
			if limit := registry.Int(registry.KeyAuditExportMaxQueued, inst); open >= limit {
				return fmt.Errorf("%w: audit export: rule audit.export_max_queued: at most %d exports may be queued or running per requester", ErrExportQueueFull, limit)
			}
			return slithub_audit_model.InsertExport(ctx, e)
		}); err != nil {
			return 0, err
		}
		if exportQueue != nil {
			if err := exportQueue.Push(e.ID); err != nil {
				log.Error("slithub audit export %d: queue: %v", e.ID, err)
			}
		}
		return e.ID, nil
	}
	start(total)
	n, err := writeAll(ctx, opts, format, w)
	if err != nil {
		log.Error("slithub audit export: %v", err) // the body is started; the client sees fewer rows than X-Total-Count
	}
	// the rows written are recorded also when the write failed (X9-04); a client that went away cancels ctx
	if err := RecordExport(context.WithoutCancel(ctx), doer, f, format, n); err != nil {
		log.Error("slithub audit export: record: %v", err)
	}
	return 0, nil
}

func exportDir() string { return util.FilePathJoinAbs(setting.AppDataPath, "slithub", "audit_exports") }

func exportPath(e *slithub_audit_model.Export) string {
	return util.FilePathJoinAbs(exportDir(), fmt.Sprintf("%d.%s", e.ID, e.Format))
}

func keep() time.Duration {
	return time.Duration(registry.Int(registry.KeyAuditExportKeepHours, inst)) * time.Hour
}

// sweep deletes the exports older than audit.export_keep_hours and their files.
func sweep(ctx context.Context) {
	old, err := slithub_audit_model.DeleteExportsBefore(ctx, time.Now().Add(-keep()).Unix())
	if err != nil {
		log.Error("slithub audit export sweep: %v", err)
	}
	for _, e := range old {
		if err := os.Remove(exportPath(e)); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Error("slithub audit export sweep %d: %v", e.ID, err)
		}
	}
}

// handleExport runs queued exports, one at a time (contract S16 section 4.1, background handler).
func handleExport(ids ...int64) []int64 {
	ctx := graceful.GetManager().ShutdownContext()
	for _, id := range ids {
		if err := runExport(ctx, id); err != nil {
			log.Error("slithub audit export %d: %v", id, err)
			if err := slithub_audit_model.FinishExport(ctx, id, slithub_audit_model.ExportFailed, 0); err != nil {
				log.Error("slithub audit export %d: %v", id, err)
			}
		}
	}
	return nil
}

func runExport(ctx context.Context, id int64) error {
	sweep(ctx)
	if ok, err := slithub_audit_model.ClaimExport(ctx, id); err != nil || !ok {
		return err
	}
	e, err := slithub_audit_model.GetExport(ctx, id)
	if err != nil {
		return err
	}
	u, err := user_model.GetUserByID(ctx, e.RequesterID)
	if err != nil {
		return err
	}
	f := new(Filter)
	if err := json.Unmarshal([]byte(e.Filter), f); err != nil {
		return err
	}
	opts, err := Resolve(ctx, u, f) // a requester who lost access gets status failed and no mail
	if err != nil {
		return err
	}
	if err := os.MkdirAll(exportDir(), 0o750); err != nil {
		return err
	}
	tmp := util.FilePathJoinAbs(exportDir(), strconv.FormatInt(e.ID, 10)+".tmp")
	file, err := os.Create(tmp)
	if err != nil {
		return err
	}
	n, err := writeAll(ctx, opts, e.Format, file)
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, exportPath(e))
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := slithub_audit_model.FinishExport(ctx, id, slithub_audit_model.ExportDone, n); err != nil {
		return err
	}
	if err := RecordExport(ctx, u, f, e.Format, n); err != nil {
		log.Error("slithub audit export %d: record: %v", id, err)
	}
	expires := time.Unix(e.CreatedUnix, 0).Add(keep()).UTC().Format(time.RFC3339)
	if err := slithub_mail.SendUser(ctx, u, "mail/slithub/audit_export_ready", "slithub.mail.audit_export_ready", map[string]any{
		"Link": setting.AppURL + "-/audit/exports/" + strconv.FormatInt(id, 10), "Count": n, "Expires": expires,
	}); err != nil {
		log.Error("slithub audit export %d: mail: %v", id, err) // the export stays done
	}
	return nil
}

// Download returns the file of a finished background export of doer; util.ErrNotExist for another requester, a
// failed or expired export, util.ErrAlreadyExist (409) while it runs.
func Download(ctx context.Context, doer *user_model.User, id int64) (path, format string, err error) {
	sweep(ctx)
	if doer == nil {
		return "", "", util.ErrNotExist
	}
	e, err := slithub_audit_model.GetExport(ctx, id)
	if err != nil {
		return "", "", err
	}
	switch {
	case e.RequesterID != doer.ID || e.Status == slithub_audit_model.ExportFailed:
		return "", "", util.ErrNotExist
	case e.Status != slithub_audit_model.ExportDone:
		return "", "", util.NewAlreadyExistErrorf("export is not ready")
	}
	// D-61: the requester must still see the view, and not a narrower one than the stored file
	f := new(Filter)
	if err := json.Unmarshal([]byte(e.Filter), f); err != nil {
		return "", "", err
	}
	if opts, err := Resolve(ctx, doer, f); err != nil || opts.ActorID != f.ActorID {
		return "", "", util.ErrNotExist
	}
	path = exportPath(e)
	if _, err := os.Stat(path); err != nil {
		return "", "", util.ErrNotExist
	}
	return path, e.Format, nil
}

// Init starts the export queue and queues the exports interrupted by a restart.
func Init() error {
	exportQueue = queue.CreateUniqueQueue(graceful.GetManager().ShutdownContext(), "slithub_audit_export", handleExport)
	if exportQueue == nil {
		return errors.New("unable to create slithub_audit_export queue")
	}
	go graceful.GetManager().RunWithCancel(exportQueue)
	ids, err := slithub_audit_model.PendingExportIDs(graceful.GetManager().ShutdownContext())
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := exportQueue.Push(id); err != nil {
			log.Error("slithub audit export %d: queue: %v", id, err)
		}
	}
	return nil
}

// SyncLimit is audit.export_sync_limit: the most events an export answers at once.
func SyncLimit() int64 { return registry.Int(registry.KeyAuditExportSyncLimit, inst) }
