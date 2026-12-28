// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"io"

	audit_model "gitea.dev/models/audit"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
)

// exportPageSize is the number of events one export query reads; an internal robustness constant (A-50),
// the same value as upstream's auditExportPageSize.
const exportPageSize = 1000

// ExportV1 writes the events matching opts as a JSON array of AuditEventV1 (S9 4.5, BR-GOV-02-007).
// It fetches the first page before calling start, so an error before start can still be answered;
// an error after start is logged and ends the body (the client sees fewer elements than the total).
func ExportV1(ctx context.Context, doer *user_model.User, opts *audit_model.EventSearchOptions, w io.Writer, start func(total int64)) error {
	if doer == nil || !doer.IsAdmin {
		return util.ErrPermissionDenied
	}
	opts.PageSize, opts.Page = exportPageSize, 1
	events, total, err := audit.FindEvents(ctx, opts)
	if err != nil {
		return err
	}
	start(total)
	if err := writeV1(ctx, w, opts, events); err != nil {
		log.Error("slithub audit v1 export: %v", err)
	}
	return nil
}

func writeV1(ctx context.Context, w io.Writer, opts *audit_model.EventSearchOptions, events []*audit_model.Event) error {
	if _, err := io.WriteString(w, "["); err != nil {
		return err
	}
	first := true
	for {
		ids := make([]int64, len(events))
		for i, e := range events {
			ids[i] = e.ID
		}
		chain, err := slithub_audit_model.ChainRows(ctx, ids)
		if err != nil {
			return err
		}
		for _, e := range events {
			b, err := json.Marshal(ToV1(e, chain[e.ID]))
			if err != nil {
				return err
			}
			if !first {
				b = append([]byte{','}, b...)
			}
			first = false
			if _, err := w.Write(b); err != nil {
				return err
			}
		}
		if len(events) < exportPageSize {
			break
		}
		opts.Page++
		if events, _, err = audit.FindEvents(ctx, opts); err != nil {
			return err
		}
	}
	_, err := io.WriteString(w, "]")
	return err
}
