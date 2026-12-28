// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	"gitea.dev/services/context"
	slithub_auditview "gitea.dev/services/slithub/auditview"
)

// RequireAuditLogReader answers 403 unless the doer is a site administrator or of the auditor class (contract S30
// D4, D8, BR-PLANS-01-013).
func RequireAuditLogReader(ctx *context.APIContext) {
	if !slithub_auditview.MayReadInstance(ctx, ctx.Doer) {
		ctx.APIError(http.StatusForbidden, slithub_auditview.InstanceReaderRule)
	}
}

// ListInstanceAuditEvents lists the audit events of the instance for site administrators and auditors
func ListInstanceAuditEvents(ctx *context.APIContext) {
	// swagger:operation GET /audit/events miscellaneous listInstanceAuditEvents
	// ---
	// summary: List the instance's audit events for site administrators and the auditor class, newest first, with a keyset cursor
	// produces:
	// - application/json
	// parameters:
	// - name: action
	//   in: query
	//   description: event type, or a type family such as user:impersonation
	//   type: string
	// - name: actor
	//   in: query
	//   description: user name of the actor
	//   type: string
	// - name: origin
	//   in: query
	//   description: origin of the event
	//   type: string
	// - name: include
	//   in: query
	//   description: "all (default), git (only Git events), web or -git (everything except Git events)"
	//   type: string
	// - name: group
	//   in: query
	//   description: organisation name; events of the group, its subgroups and their repositories
	//   type: string
	// - name: repo
	//   in: query
	//   description: repository as owner/name
	//   type: string
	// - name: since
	//   in: query
	//   description: earliest event time (RFC 3339, inclusive); default until minus 90 days
	//   type: string
	//   format: date-time
	// - name: until
	//   in: query
	//   description: latest event time (RFC 3339, inclusive); default now
	//   type: string
	//   format: date-time
	// - name: cursor
	//   in: query
	//   description: chain seq of the last event of the previous page (keyset paging)
	//   type: integer
	// - name: limit
	//   in: query
	//   description: page size of results
	//   type: integer
	// responses:
	//   "200":
	//     "$ref": "#/responses/AuditEventV1List"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "422":
	//     "$ref": "#/responses/validationError"
	//   "429":
	//     "$ref": "#/responses/error"
	listAuditEvents(ctx, slithub_auditview.ViewInstance, 0)
}
