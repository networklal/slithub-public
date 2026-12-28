// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package placeholder // slithub: BR-MIG-04-008

import (
	"context"
	"strings"

	"gitea.dev/models/organization"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/util"
)

// Statuses of a bulk row.
const (
	RowProcessed = "processed"
	RowFailed    = "failed"
	RowSkipped   = "skipped"
)

// RowResult is the outcome of one bulk row.
type RowResult struct {
	BulkRow
	SourceUsername, Status, Reason string
}

// BulkResult counts the outcomes of a bulk run.
type BulkResult struct {
	Processed, Failed, Skipped int
	Rows                       []RowResult
}

var request = Request // a variable for the tests

// Bulk sends one reassignment request per row; a row never stops the others. The target's consent applies to each.
func Bulk(ctx context.Context, doer *user_model.User, org *organization.Organization, rows []BulkRow) (*BulkResult, error) {
	if limit := MaxRows(); len(rows) > limit {
		return nil, util.NewInvalidArgumentErrorf("too many reassignments: at most %d (rule placeholder.bulk_max_rows)", limit)
	}
	if err := checkOwner(ctx, doer, org); err != nil {
		return nil, err
	}
	res := &BulkResult{Rows: make([]RowResult, 0, len(rows))}
	for _, row := range rows {
		out := RowResult{BulkRow: row, Status: RowProcessed}
		username, open, err := openRequest(ctx, doer, org, row)
		out.SourceUsername = username
		switch {
		case row.Target == "":
			out.Status, out.Reason = RowSkipped, "no target"
		case open:
			out.Status, out.Reason = RowSkipped, "already has a pending or completed reassignment"
		default:
			if err == nil {
				_, err = request(ctx, doer, org, row.Placeholder, ResolveTarget(ctx, doer, row.Target))
			}
			if err != nil {
				out.Status = RowFailed
				if out.Reason, _ = util.ErrorUnwrapForUser(err); out.Reason == "" { // driver text never reaches a caller
					log.Error("bulk reassignment row %d of organisation %d: %v", row.N, org.ID, err)
					out.Reason = "internal error"
				}
			}
		}
		switch out.Status {
		case RowProcessed:
			res.Processed++
		case RowFailed:
			res.Failed++
		default:
			res.Skipped++
		}
		res.Rows = append(res.Rows, out)
	}
	return res, nil
}

// openRequest reports whether the row's placeholder already has a pending or completed request; an unknown placeholder
// is left to Request, which names the refusal.
func openRequest(ctx context.Context, doer *user_model.User, org *organization.Organization, row BulkRow) (string, bool, error) {
	if row.Target == "" {
		return "", false, nil
	}
	p, err := Get(ctx, doer, org, row.Placeholder)
	if err != nil {
		return "", false, err
	}
	latest, err := latestRequest(ctx, p.ID)
	if err != nil || latest == nil {
		return p.SourceUsername, false, err
	}
	return p.SourceUsername, latest.State == slithub_placeholder_model.StatePending || latest.State == slithub_placeholder_model.StateCompleted, nil
}

// ResolveTarget turns a public primary e-mail into its login. Any other e-mail stays as typed, so that it fails like
// an unknown user (MB-11).
func ResolveTarget(ctx context.Context, doer *user_model.User, s string) string {
	if !strings.Contains(s, "@") {
		return s
	}
	u, err := user_model.GetUserByEmail(ctx, s)
	if err != nil {
		if !user_model.IsErrUserNotExist(err) {
			log.Error("bulk reassignment target lookup: %T", err) // no address in the log
		}
		return s
	}
	if u.KeepEmailPrivate || !strings.EqualFold(u.Email, s) || !user_model.IsUserVisibleToViewer(ctx, u, doer) {
		return s
	}
	return u.Name
}
