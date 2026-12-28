// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/modules/httplib"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"
	shared_audit "gitea.dev/routers/web/shared/audit"
	"gitea.dev/routers/web/slithub/auditfilter"
	"gitea.dev/services/audit"
	"gitea.dev/services/context"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_auditview "gitea.dev/services/slithub/auditview"
)

// ExportAuditV1 answers /-/admin/monitor/audit_logs/export?schema=v1: a JSON array of AuditEventV1 (S9 4.5, BR-GOV-02-007).
func ExportAuditV1(ctx *context.Context, opts *audit_model.EventSearchOptions) {
	err := slithub_audit.ExportV1(ctx, ctx.Doer, opts, ctx.Resp, func(total int64) {
		httplib.ServeSetHeaders(ctx.Resp, httplib.ServeHeaderOptions{
			ContentType:        "application/json; charset=utf-8",
			Filename:           fmt.Sprintf("gitea-audit-log-%s.json", time.Now().UTC().Format("20060102-150405Z")),
			ContentDisposition: httplib.ContentDispositionAttachment,
		})
		ctx.SetTotalCountHeader(total)
		ctx.Resp.WriteHeader(http.StatusOK)
	})
	switch {
	case errors.Is(err, util.ErrPermissionDenied):
		ctx.HTTPError(http.StatusForbidden)
	case err != nil:
		ctx.ServerError("ExportAuditV1", err)
	}
}

// serveExport answers an export of a view (BR-GOV-02-016): the file at once, or 202 with the background export's
// location above audit.export_sync_limit.
func serveExport(ctx *context.Context, f *slithub_auditview.Filter, format string) {
	id, err := slithub_auditview.Export(ctx, ctx.Doer, f, format, ctx.Resp, func(total int64) {
		httplib.ServeSetHeaders(ctx.Resp, httplib.ServeHeaderOptions{
			ContentType:        slithub_auditview.ContentTypes[format],
			Filename:           fmt.Sprintf("audit-%s-%s.%s", f.View, time.Now().UTC().Format("20060102-150405Z"), format),
			ContentDisposition: httplib.ContentDispositionAttachment,
		})
		ctx.SetTotalCountHeader(total)
		ctx.Resp.WriteHeader(http.StatusOK)
	})
	switch {
	case errors.Is(err, util.ErrNotExist):
		ctx.NotFound(nil)
	case errors.Is(err, util.ErrPermissionDenied):
		ctx.HTTPError(http.StatusForbidden)
	case errors.Is(err, util.ErrInvalidArgument):
		ctx.HTTPError(http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, slithub_auditview.ErrExportQueueFull):
		ctx.HTTPError(http.StatusTooManyRequests, err.Error())
	case err != nil:
		ctx.ServerError("auditview.Export", err)
	case id > 0:
		link := setting.AppSubURL + "/-/audit/exports/" + strconv.FormatInt(id, 10)
		ctx.Resp.Header().Set("Location", link)
		ctx.Data["SlithubAuditExportLink"] = link
		ctx.HTML(http.StatusAccepted, "slithub/audit/export_started")
	}
}

// viewExport exports a scoped view with the filters of its page; the default format is jsonl.
func viewExport(ctx *context.Context, scopeType audit_model.ScopeType, scopeID int64) {
	shared_audit.SearchOptionsFromRequest(ctx, scopeType, scopeID)
	if ctx.Written() {
		return
	}
	f, msg := auditfilter.Filter(ctx)
	if f == nil {
		ctx.HTTPError(http.StatusUnprocessableEntity, msg)
		return
	}
	serveExport(ctx, f, cmp.Or(ctx.FormString("format"), slithub_auditview.FormatJSONL))
}

// ExportUserAudit answers /user/settings/audit_logs/export (BR-GOV-02-002 #4).
func ExportUserAudit(ctx *context.Context) {
	viewExport(ctx, audit_model.ScopeUser, ctx.Doer.ID)
}

// ExportRepoAudit answers /{owner}/{repo}/settings/audit_logs/export (BR-GOV-02-016 #4).
func ExportRepoAudit(ctx *context.Context) {
	viewExport(ctx, audit_model.ScopeRepository, ctx.Repo.Repository.ID)
}

// ExportOrgAudit answers /org/{org}/settings/audit_logs/export (BR-GOV-02-016 #4).
func ExportOrgAudit(ctx *context.Context) {
	viewExport(ctx, audit_model.ScopeOrganization, ctx.Org.Organization.ID)
}

// ExportAudit takes over the instance export (hook 4) for format=csv, json or jsonl and for any export above
// audit.export_sync_limit; false leaves the upstream JSONL and the S9 schema=v1 bodies to the caller.
func ExportAudit(ctx *context.Context, opts *audit_model.EventSearchOptions) bool {
	f, msg := auditfilter.Filter(ctx)
	format := ctx.FormString("format")
	if format == "" {
		count := *opts
		count.Page, count.PageSize = 1, 1
		_, total, err := audit.FindEvents(ctx, &count)
		if err != nil {
			ctx.ServerError("FindEvents", err)
			return true
		}
		if f == nil || total <= slithub_auditview.SyncLimit() {
			return false
		}
		format = slithub_auditview.FormatJSONL // a background file always holds v1 records
	}
	if f == nil {
		ctx.HTTPError(http.StatusUnprocessableEntity, msg)
		return true
	}
	serveExport(ctx, f, format)
	return true
}

// RecordUpstreamExport records audit_events_export after an upstream JSONL or S9 schema=v1 instance export (hook 4).
func RecordUpstreamExport(ctx *context.Context, opts audit_model.EventSearchOptions) {
	f, _ := auditfilter.Filter(ctx)
	if f == nil || ctx.Resp.WrittenStatus() != http.StatusOK {
		return
	}
	format := "upstream"
	if ctx.FormString("schema") == "v1" {
		format = "v1"
	}
	opts.Page, opts.PageSize = 1, 1
	_, total, err := audit.FindEvents(ctx, &opts)
	if err == nil {
		err = slithub_auditview.RecordExport(ctx, ctx.Doer, f, format, total)
	}
	if err != nil {
		log.Error("slithub audit export: record: %v", err)
	}
}

// DownloadAuditExport answers /-/audit/exports/{id}: the file of a finished background export, for its requester only.
func DownloadAuditExport(ctx *context.Context) {
	path, format, err := slithub_auditview.Download(ctx, ctx.Doer, ctx.PathParamInt64("id"))
	switch {
	case errors.Is(err, util.ErrNotExist):
		ctx.NotFound(nil)
		return
	case errors.Is(err, util.ErrAlreadyExist):
		ctx.HTTPError(http.StatusConflict, err.Error())
		return
	case err != nil:
		ctx.ServerError("auditview.Download", err)
		return
	}
	file, err := os.Open(path)
	if err != nil {
		ctx.NotFound(nil)
		return
	}
	defer file.Close()
	httplib.ServeSetHeaders(ctx.Resp, httplib.ServeHeaderOptions{
		ContentType:        slithub_auditview.ContentTypes[format],
		Filename:           fmt.Sprintf("audit-export-%d.%s", ctx.PathParamInt64("id"), format),
		ContentDisposition: httplib.ContentDispositionAttachment,
	})
	ctx.Resp.WriteHeader(http.StatusOK)
	if _, err := io.Copy(ctx.Resp, file); err != nil {
		log.Debug("slithub audit export download: %v", err)
	}
}
