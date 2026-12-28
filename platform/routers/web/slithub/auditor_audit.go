// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/modules/templates"
	shared_audit "gitea.dev/routers/web/shared/audit"
	"gitea.dev/services/context"
	slithub_auditview "gitea.dev/services/slithub/auditview"
)

const (
	tplAuditorLogs templates.TplName = "slithub/audit/auditor_logs"
	auditTokenRule                   = "audit: rule audit_token_scope: a token needs the read:admin scope to read the instance audit log"
)

// RequireAuditTokenScope keeps tokens on /-/audit/logs within their scope (contract S30 D7, D11): a restricted token
// gets the gate text of X11a 4.7; a token that is public-only or lacks read:admin gets auditTokenRule. A session or a
// basic password carries no token scope and passes.
func RequireAuditTokenScope(ctx *context.Context) {
	if tokenscope.RestrictedCredential(ctx, ctx.Data) {
		ctx.HTTPError(http.StatusForbidden, "token: rule restriction: a restricted access token cannot use a route without a repository or owner target")
		return
	}
	scope, ok := ctx.Data["ApiTokenScope"].(auth_model.AccessTokenScope)
	if !ok {
		return
	}
	publicOnly, err1 := scope.PublicOnly()
	readAdmin, err2 := scope.HasScope(auth_model.AccessTokenScopeReadAdmin)
	if err1 != nil || err2 != nil || publicOnly || !readAdmin {
		ctx.HTTPError(http.StatusForbidden, auditTokenRule)
	}
}

// RequireAuditLogReader answers 403 unless the doer is a site administrator or of the auditor class (contract S30 D4).
func RequireAuditLogReader(ctx *context.Context) {
	if !slithub_auditview.MayReadInstance(ctx, ctx.Doer) {
		ctx.HTTPError(http.StatusForbidden, slithub_auditview.InstanceReaderRule)
	}
}

// AuditorAuditLogs answers /-/audit/logs: the instance audit log outside the admin area (BR-PLANS-01-013).
func AuditorAuditLogs(ctx *context.Context) {
	shared_audit.View(ctx, shared_audit.ViewOptions{Template: tplAuditorLogs})
}

// ExportAuditorAudit answers /-/audit/logs/export (BR-PLANS-01-013 #2, #3).
func ExportAuditorAudit(ctx *context.Context) {
	viewExport(ctx, "", 0)
}
