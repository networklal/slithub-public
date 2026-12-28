// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package placeholder // slithub: BR-MIG-04-008

import (
	"bufio"
	"context"
	"encoding/csv"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
)

// ErrNoFile and ErrTooLarge are the refusals of an upload before its content is read.
var (
	ErrNoFile   = util.NewInvalidArgumentErrorf("CSV file is missing")
	ErrTooLarge = util.NewInvalidArgumentErrorf("CSV file is too large (rule placeholder.bulk_max_rows)")
)

const (
	maxRowBytes   = 1024      // a generous row of the export: names are at most 255 characters each
	maxSlackBytes = 64 * 1024 // header and quoting
)

// MaxRows is the row cap of one upload or bulk call.
func MaxRows() int {
	return int(registry.Int("placeholder.bulk_max_rows", registry.Scope{Kind: registry.ScopeInstance}))
}

// MaxUploadBytes bounds an upload before it is read.
func MaxUploadBytes() int64 { return int64(MaxRows())*maxRowBytes + maxSlackBytes }

// BulkRow of an upload or a bulk call. N counts data rows from 1 in file order.
type BulkRow struct {
	N           int
	Placeholder string
	Target      string
}

// ParseBulkCSV reads the columns placeholder_id and target_user in any order.
func ParseBulkCSV(r io.Reader) ([]BulkRow, error) {
	br := bufio.NewReader(r)
	if bom, _ := br.Peek(3); string(bom) == "\ufeff" {
		_, _ = br.Discard(3)
	}
	in := csv.NewReader(br)
	in.FieldsPerRecord = -1
	header, err := in.Read()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, util.NewInvalidArgumentErrorf("CSV cannot be read: %v", err)
	}
	id, target := slices.Index(header, "placeholder_id"), slices.Index(header, "target_user")
	if id < 0 || target < 0 {
		return nil, util.NewInvalidArgumentErrorf("CSV header must contain placeholder_id and target_user")
	}
	cell := func(rec []string, i int) string {
		if i >= len(rec) {
			return ""
		}
		return strings.TrimSpace(rec[i])
	}
	limit := MaxRows()
	var rows []BulkRow
	for {
		rec, err := in.Read()
		if errors.Is(err, io.EOF) {
			return rows, nil
		} else if err != nil {
			return nil, util.NewInvalidArgumentErrorf("CSV cannot be read: %v", err)
		}
		if len(rows) >= limit {
			return nil, util.NewInvalidArgumentErrorf("CSV has more than %d rows (rule placeholder.bulk_max_rows)", limit)
		}
		rows = append(rows, BulkRow{N: len(rows) + 1, Placeholder: cell(rec, id), Target: cell(rec, target)})
	}
}

// csvCell neutralises a cell that a spreadsheet would read as a formula.
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// Export writes the placeholders of org by ID; those whose latest request is completed only with includeReassigned.
func Export(ctx context.Context, doer *user_model.User, org *organization.Organization, w io.Writer, includeReassigned bool) error {
	if err := checkOwner(ctx, doer, org); err != nil {
		return err
	}
	var found []*slithub_placeholder_model.Placeholder
	if err := db.GetEngine(ctx).Where("top_org_id = ?", org.ID).Asc("id").Find(&found); err != nil {
		return err
	}
	var requests []*slithub_placeholder_model.Reassignment
	if err := db.GetEngine(ctx).Where("top_org_id = ?", org.ID).Asc("id").Find(&requests); err != nil {
		return err
	}
	latest := make(map[int64]*slithub_placeholder_model.Reassignment, len(found))
	for _, r := range requests { // ascending: the newest request of a placeholder wins
		latest[r.PlaceholderID] = r
	}
	var targetIDs []int64
	for _, r := range latest {
		if r.State == slithub_placeholder_model.StateCompleted {
			targetIDs = append(targetIDs, r.TargetID)
		}
	}
	targets, err := user_model.GetUsersMapByIDs(ctx, targetIDs)
	if err != nil {
		return err
	}
	out := csv.NewWriter(w)
	write := func(cells ...string) error {
		for i := range cells {
			cells[i] = csvCell(cells[i])
		}
		return out.Write(cells)
	}
	if err := write("placeholder_id", "source_hostname", "source_user_id", "source_username", "source_name", "status", "target_user"); err != nil {
		return err
	}
	for _, p := range found {
		status, target := "", ""
		if r := latest[p.ID]; r != nil {
			status = r.State
			if status == slithub_placeholder_model.StateCompleted {
				if !includeReassigned {
					continue
				}
				target = user_model.GhostUserName
				if u := targets[r.TargetID]; u != nil {
					target = u.Name
				}
			}
		}
		if err := write(strconv.FormatInt(p.ID, 10), p.SourceHost, strconv.FormatInt(p.SourceUserID, 10), p.SourceUsername,
			p.SourceDisplayName, status, target); err != nil {
			return err
		}
	}
	out.Flush()
	return out.Error()
}

// latestRequest is the newest request of a placeholder, or nil.
func latestRequest(ctx context.Context, placeholderID int64) (*slithub_placeholder_model.Reassignment, error) {
	r := &slithub_placeholder_model.Reassignment{}
	has, err := db.GetEngine(ctx).Where("placeholder_id = ?", placeholderID).Desc("id").Get(r)
	if err != nil || !has {
		return nil, err
	}
	return r, nil
}
