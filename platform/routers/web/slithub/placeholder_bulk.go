// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub // slithub: BR-MIG-04-008

import (
	"bytes"
	"errors"

	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_placeholder "gitea.dev/services/slithub/placeholder"
)

// ExportPlaceholdersCSV downloads the placeholders of the organisation.
func ExportPlaceholdersCSV(ctx *context.Context) {
	var buf bytes.Buffer
	if err := slithub_placeholder.Export(ctx, ctx.Doer, ctx.Org.Organization, &buf, ctx.FormBool("include_reassigned")); err != nil {
		placeholderFailed(ctx, err)
		return
	}
	ctx.Resp.Header().Set("Content-Type", "text/csv; charset=utf-8")
	ctx.Resp.Header().Set("Content-Disposition", `attachment; filename="`+ctx.Org.Organization.Name+`-placeholders.csv"`)
	_, _ = ctx.Resp.Write(buf.Bytes())
}

// readUpload refuses the file by its size before reading it, then parses it.
func readUpload(ctx *context.Context) ([]slithub_placeholder.BulkRow, error) {
	file, header, err := ctx.Req.FormFile("file")
	if err != nil {
		return nil, slithub_placeholder.ErrNoFile
	}
	defer file.Close()
	if header.Size > slithub_placeholder.MaxUploadBytes() {
		return nil, slithub_placeholder.ErrTooLarge
	}
	return slithub_placeholder.ParseBulkCSV(file)
}

// ImportPlaceholdersCSV sends the requests of an uploaded file and shows the result; it is not stored (MB-10).
func ImportPlaceholdersCSV(ctx *context.Context) {
	if ok, err := slithub_placeholder.Manages(ctx, ctx.Org.Organization.ID); err != nil {
		ctx.ServerError("placeholder Manages", err)
		return
	} else if !ok {
		ctx.NotFound(nil)
		return
	}
	rows, err := readUpload(ctx)
	if err == nil {
		var res *slithub_placeholder.BulkResult
		if res, err = slithub_placeholder.Bulk(ctx, ctx.Doer, ctx.Org.Organization, rows); err == nil {
			ctx.Data["SlithubBulkResult"] = res
		}
	}
	if errors.Is(err, util.ErrInvalidArgument) {
		ctx.Data["SlithubBulkError"] = err.Error()
	} else if err != nil {
		placeholderFailed(ctx, err)
		return
	}
	OrgPlaceholders(ctx)
}
