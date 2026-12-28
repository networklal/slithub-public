// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package admin

import (
	"fmt"
	"net/http"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/modules/httplib"
	"gitea.dev/modules/log"
	shared_audit "gitea.dev/routers/web/shared/audit"
	"gitea.dev/services/audit"
	"gitea.dev/services/context"

	slithub_web "gitea.dev/routers/web/slithub" // slithub: BR-GOV-02-007
	slithub_obs "gitea.dev/services/slithub/obs" // slithub: BR-ADMIN-07-002
)

const auditExportPageSize = 1000

func ViewAuditLogs(ctx *context.Context) {
	slithub_web.AdminAuditData(ctx) // slithub: BR-GOV-02-009
	shared_audit.View(ctx, shared_audit.ViewOptions{
		Template: "admin/audit/list",
		PageData: map[string]any{"PageIsAdminMonitorAudit": true, "SlithubGroupRecreate": true}, // slithub: BR-ORG-01-030
	})
}

func ExportAuditLogs(ctx *context.Context) {
	defer slithub_obs.ImportLineAuditExport(ctx.Doer) // slithub: BR-ADMIN-07-002
	// the export mirrors the filters of the listing it was started from
	searchOpts := shared_audit.SearchOptionsFromRequest(ctx, "", 0)
	searchOpts.Sort = audit_model.SortTimestampAsc
	searchOpts.PageSize = auditExportPageSize
	if ctx.Written() { // slithub: BR-GOV-02-016
		return // slithub: BR-GOV-02-016
	} // slithub: BR-GOV-02-016
	if slithub_web.ExportAudit(ctx, searchOpts) { // slithub: BR-GOV-02-016
		return // slithub: BR-GOV-02-016
	} // slithub: BR-GOV-02-016
	defer slithub_web.RecordUpstreamExport(ctx, *searchOpts) // slithub: BR-GOV-02-016
	if ctx.FormString("schema") == "v1" { // slithub: BR-GOV-02-007
		slithub_web.ExportAuditV1(ctx, searchOpts) // slithub: BR-GOV-02-007
		return                                     // slithub: BR-GOV-02-007
	} // slithub: BR-GOV-02-007

	page := 1
	findPage := func() ([]*audit_model.Event, int64, error) {
		searchOpts.Page = page
		return audit.FindEvents(ctx, searchOpts)
	}

	// the first page is fetched before any header is written so a failing query still results in a proper error page
	events, total, err := findPage()
	if err != nil {
		ctx.ServerError("FindEvents", err)
		return
	}

	httplib.ServeSetHeaders(ctx.Resp, httplib.ServeHeaderOptions{
		ContentType:        "application/x-ndjson; charset=utf-8",
		Filename:           fmt.Sprintf("gitea-audit-log-%s.jsonl", time.Now().UTC().Format("20060102-150405Z")),
		ContentDisposition: httplib.ContentDispositionAttachment,
	})
	ctx.SetTotalCountHeader(total) // lets a client detect an export truncated by a mid-stream failure
	ctx.Resp.WriteHeader(http.StatusOK)

	for {
		if err := audit.WriteEventsAsJSON(ctx.Resp, events); err != nil {
			log.Debug("Unable to write audit log export: %v", err)
			return
		}
		if len(events) < auditExportPageSize {
			return
		}

		page++
		events, _, err = findPage()
		if err != nil {
			log.Error("Unable to continue audit log export: %v", err)
			return
		}
	}
}
