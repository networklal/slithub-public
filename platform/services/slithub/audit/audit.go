// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package audit is slithub's transactional audit API and the audit event v1 view.
package audit

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_repository "gitea.dev/services/slithub/repository"
)

// SchemaV1 is the published JSON Schema of AuditEventV1.
//
//go:embed audit_event_v1.schema.json
var SchemaV1 []byte

var ActionAuditEventsPrune = audit_model.Define("audit_events_prune", "Pruned audit events recorded before the retention cutoff.")

// upstreamDefaultKey is the value modules/setting/security.go substitutes for an empty [security] SECRET_KEY.
// It is public, so a server using it would void the audit ip_address HMAC (D4).
const upstreamDefaultKey = "!#@FDEWREWR&*("

// CheckRecordOutput is the start check: it fails unless audit events are recorded in the database
// and [security] SECRET_KEY is set to a non-default value.
func CheckRecordOutput() error {
	if setting.Audit.RecordOutput != setting.AuditRecordOutputDatabase {
		return fmt.Errorf("slithub requires [audit] RECORD_OUTPUT=database (GITEA__audit__RECORD_OUTPUT=database in deploy/app.env), found %q", setting.Audit.RecordOutput)
	}
	if setting.SecretKey == "" || setting.SecretKey == upstreamDefaultKey {
		return errors.New("slithub requires [security] SECRET_KEY set to a random secret, not empty and not the upstream default (set GITEA__security__SECRET_KEY in the secrets env file)")
	}
	return nil
}

// RecordTx writes a chained audit event inside the caller's transaction; an error must roll the change back.
// Secrets never go into before or after: pass "changed".
func RecordTx(ctx context.Context, doer *user_model.User, action audit_model.Action, scope audit_model.EntityRef, before, after any) error {
	_, err := RecordTxID(ctx, doer, action, scope, before, after)
	return err
}

// RecordTxWith is RecordTx with named fields at the top level of the metadata, beside before and after, so the
// message placeholders can use them (contract S15 section 4); a field named before or after is an error.
func RecordTxWith(ctx context.Context, doer *user_model.User, action audit_model.Action, scope audit_model.EntityRef, before, after any, fields map[string]any) error {
	if _, ok := fields["before"]; ok {
		return errors.New("audit.RecordTxWith: field before is reserved")
	}
	if _, ok := fields["after"]; ok {
		return errors.New("audit.RecordTxWith: field after is reserved")
	}
	_, err := recordTx(ctx, doer, action, scope, before, after, fields)
	return err
}

// RecordTxID is RecordTx returning the inserted event's ID (C2 4.1: an erasure stores its final event's ID).
func RecordTxID(ctx context.Context, doer *user_model.User, action audit_model.Action, scope audit_model.EntityRef, before, after any) (int64, error) {
	return recordTx(ctx, doer, action, scope, before, after, nil)
}

func recordTx(ctx context.Context, doer *user_model.User, action audit_model.Action, scope audit_model.EntityRef, before, after any, fields map[string]any) (int64, error) {
	if !db.InTransaction(ctx) {
		return 0, errors.New("audit.RecordTx needs a transaction")
	}
	metadata := map[string]any{}
	for k, v := range fields {
		metadata[k] = v
	}
	if before != nil {
		metadata["before"] = before
	}
	if after != nil {
		metadata["after"] = after
	}
	if len(metadata) == 0 {
		metadata = nil
	}
	e := audit.BuildEventAs(ctx, doer, action, scope, metadata)
	if err := slithub_audit_model.InsertChained(ctx, e); err != nil {
		return 0, err
	}
	return e.ID, nil
}

// RetentionPeriod is the age at which the scheduled prune deletes events (registry audit.retention_days); 0 keeps them.
func RetentionPeriod() time.Duration {
	return time.Duration(registry.Int(registry.KeyAuditRetentionDays, registry.Scope{Kind: registry.ScopeInstance})) * 24 * time.Hour
}

// Prune deletes events older than olderThan, leaves an anchor and records audit_events_prune, all in one transaction.
// A nil doer or a negative ID is the scheduled run.
func Prune(ctx context.Context, doer *user_model.User, olderThan time.Duration) error {
	if doer != nil && doer.ID > 0 && !doer.IsAdmin {
		return util.ErrPermissionDenied
	}
	gitErr := PruneGitEvents(ctx, doer) // X15-27 (b): a Git prune failure does not skip the general prune
	if gitErr != nil {
		log.Error("slithub audit: git prune: %v", gitErr)
	}
	if olderThan <= 0 {
		return gitErr
	}
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		prev := &slithub_audit_model.Anchor{}
		if _, err := db.GetEngine(ctx).Desc("id").Get(prev); err != nil {
			return err
		}
		cutoff := time.Now().Add(-olderThan)
		a, err := slithub_audit_model.PruneBefore(ctx, timeutil.TimeStamp(cutoff.Unix()))
		if err != nil || a == nil {
			return err
		}
		return RecordTx(ctx, doer, ActionAuditEventsPrune, audit.ScopeSystem(),
			map[string]any{"anchor_seq": prev.Seq},
			map[string]any{"anchor_seq": a.Seq, "pruned_count": a.PrunedCount, "cutoff": cutoff.UTC().Format(time.RFC3339)})
	}); err != nil {
		return err
	}
	return gitErr
}

// gitPruneBatch is the number of Git events one prune transaction drops (X15-27 (a)): an internal robustness
// constant below the PostgreSQL bind limit (A-50), a variable only so a test can lower it.
var gitPruneBatch = 1000

// PruneGitEvents deletes git_fetch and git_push events older than audit.git_retention_days (0: they follow
// audit.retention_days), writes a drop row per event and records audit_events_prune, in one transaction per batch of
// gitPruneBatch events (BR-GOV-02-009, X15-27). It runs before the general prune, also when that one is off.
func PruneGitEvents(ctx context.Context, doer *user_model.User) error {
	days := registry.Int(registry.KeyAuditGitRetentionDays, registry.Scope{Kind: registry.ScopeInstance})
	if days <= 0 {
		return nil
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	for {
		var n int64
		if err := db.WithTx(ctx, func(ctx context.Context) error {
			var err error
			n, err = slithub_audit_model.DropEventsBefore(ctx, slithub_audit_model.GitDropActions, timeutil.TimeStamp(cutoff.Unix()), gitPruneBatch)
			if err != nil || n == 0 {
				return err
			}
			return RecordTx(ctx, doer, ActionAuditEventsPrune, audit.ScopeSystem(), nil,
				map[string]any{"git_pruned_count": n, "cutoff": cutoff.UTC().Format(time.RFC3339)})
		}); err != nil {
			return err
		}
		if n < int64(gitPruneBatch) {
			return nil
		}
	}
}

// ListRepoEvents lists a repository's events, newest first. A maintainer (D9) sees all, any other reader only their own.
func ListRepoEvents(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, since, until *time.Time, listOpts db.ListOptions) ([]*structs.AuditEventV1, int64, error) {
	if doer == nil {
		return nil, 0, util.ErrNotExist
	}
	perm, err := slithub_repository.Readable(ctx, doer, false, repo) // X-16: REST guards public-only tokens
	if err != nil {
		return nil, 0, err
	}
	if since != nil && until != nil && since.After(*until) {
		return nil, 0, util.NewInvalidArgumentErrorf("since must not be after until")
	}

	opts := &slithub_audit_model.SearchOptions{EventSearchOptions: audit_model.EventSearchOptions{
		ListOptions: listOpts, ScopeType: audit_model.ScopeRepository, ScopeID: repo.ID, Sort: audit_model.SortTimestampDesc,
	}}
	if !perm.IsAdmin() {
		opts.ActorID = doer.ID
	}
	end := time.Now()
	if until != nil {
		end = *until
	}
	if since != nil {
		opts.Since = timeutil.TimeStamp(since.Unix())
	} else {
		if err := repo.LoadOwner(ctx); err != nil {
			return nil, 0, err
		}
		s := registry.Scope{Kind: registry.ScopeRepo, ID: repo.ID}
		if repo.Owner.IsOrganization() {
			s.OrgID = repo.OwnerID
		}
		if days := registry.Int(registry.KeyAuditViewWindowDays, s); days > 0 { // 0: no lower bound
			opts.Since = timeutil.TimeStamp(end.Add(-time.Duration(days) * 24 * time.Hour).Unix())
		}
	}
	opts.Until = timeutil.TimeStamp(end.Unix())

	events, total, err := db.FindAndCount[audit_model.Event](ctx, opts)
	if err != nil {
		return nil, 0, err
	}
	ids := make([]int64, len(events))
	for i, e := range events {
		ids[i] = e.ID
	}
	chain, err := slithub_audit_model.ChainRows(ctx, ids)
	if err != nil {
		return nil, 0, err
	}
	res := make([]*structs.AuditEventV1, len(events))
	for i, e := range events {
		res[i] = ToV1(e, chain[e.ID])
	}
	return res, total, nil
}

// VerifyChain verifies the audit chain; site administrators only.
func VerifyChain(ctx context.Context, doer *user_model.User) (*structs.AuditVerifyReport, error) {
	if doer == nil || !doer.IsAdmin {
		return nil, util.ErrPermissionDenied
	}
	r, err := slithub_audit_model.Verify(ctx)
	if err != nil {
		return nil, err
	}
	res := &structs.AuditVerifyReport{OK: r.OK, Checked: r.Checked, FirstSeq: r.FirstSeq, LastSeq: r.LastSeq, UnchainedEvents: r.UnchainedEvents, RedactedEvents: r.Redacted, CheckedAt: time.Now().UTC()}
	if a := r.Anchor; a != nil {
		res.Anchor = &structs.AuditAnchor{Seq: a.Seq, EventID: a.EventID, Hash: a.Hash, PrunedCount: a.PrunedCount, Cutoff: a.CutoffUnix.AsTime().UTC(), Created: a.CreatedUnix.AsTime().UTC()}
	}
	if b := r.FirstBroken; b != nil {
		res.FirstBroken = &structs.AuditBreak{Seq: b.Seq, EventID: b.EventID, Reason: b.Reason}
	}
	return res, nil
}
