// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package slithub holds slithub's REST handlers.
package slithub

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_auditview "gitea.dev/services/slithub/auditview"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
)

// parseTime reads an optional RFC 3339 query parameter; it answers 422 and returns false when malformed.
func parseTime(ctx *context.APIContext, name string) (*time.Time, bool) {
	s := ctx.FormString(name)
	if s == "" {
		return nil, true
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		ctx.APIError(http.StatusUnprocessableEntity, name+" must be an RFC 3339 time")
		return nil, false
	}
	return &t, true
}

// ListRepoAuditEvents lists the audit events of a repository
func ListRepoAuditEvents(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/audit/events repository repoListAuditEvents
	// ---
	// summary: List a repository's audit events, newest first (maintainers see all, other readers their own)
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   description: owner of the repo
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   description: name of the repo
	//   type: string
	//   required: true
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
	// - name: page
	//   in: query
	//   description: page number of results to return (1-based), used when no cursor is given
	//   type: integer
	// - name: limit
	//   in: query
	//   description: page size of results
	//   type: integer
	// responses:
	//   "200":
	//     "$ref": "#/responses/AuditEventV1List"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	//   "429":
	//     "$ref": "#/responses/error"
	listAuditEvents(ctx, slithub_auditview.ViewProject, ctx.Repo.Repository.ID)
}

// ListAdminAuditEvents lists the audit events of the instance
func ListAdminAuditEvents(ctx *context.APIContext) {
	// swagger:operation GET /admin/audit/events admin adminListAuditEvents
	// ---
	// summary: List the instance's audit events, newest first, with a keyset cursor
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
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "422":
	//     "$ref": "#/responses/validationError"
	//   "429":
	//     "$ref": "#/responses/error"
	listAuditEvents(ctx, slithub_auditview.ViewInstance, 0)
}

// ListOrgAuditEvents lists the audit events of a group
func ListOrgAuditEvents(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/audit/events organization orgListAuditEvents
	// ---
	// summary: List a group's audit events, newest first (owners see all, other members their own)
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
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
	// - name: repo
	//   in: query
	//   description: repository of the group as owner/name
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
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	//   "429":
	//     "$ref": "#/responses/error"
	listAuditEvents(ctx, slithub_auditview.ViewGroup, ctx.Org.Organization.ID)
}

// ListAuditTypes lists the audit event catalogue
func ListAuditTypes(ctx *context.APIContext) {
	// swagger:operation GET /audit/types miscellaneous listAuditTypes
	// ---
	// summary: List the audit event types with category, scope and the views that offer them
	// produces:
	// - application/json
	// parameters:
	// - name: view
	//   in: query
	//   description: only the types of one view (instance, group, project or user)
	//   type: string
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAuditTypeList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "422":
	//     "$ref": "#/responses/validationError"
	list := slithub_auditview.Catalogue(ctx.FormString("view"))
	if list == nil {
		ctx.APIError(http.StatusUnprocessableEntity, "rule view: view must be one of instance, group, project, user")
		return
	}
	ctx.JSON(http.StatusOK, list)
}

// auditQuery reads the filters and the cursor of an audit list; it answers 422 and returns false when a value is
// malformed; an action that is neither a type nor a family answers 422. An unknown actor, group or repository
// matches nothing.
func auditQuery(ctx *context.APIContext, view string, scopeID int64) (*slithub_auditview.Filter, int64, bool) {
	f := &slithub_auditview.Filter{View: view, ScopeID: scopeID, Origin: ctx.FormString("origin"), Include: ctx.FormTrim("include")}
	if action := audit_model.Action(ctx.FormString("action")); action != "" {
		if _, ok := audit_model.MessageTemplate(action); ok {
			f.Action = string(action)
		} else if audit_model.IsActionFilter(action) {
			f.ActionPrefix = string(action)
		} else {
			ctx.APIError(http.StatusUnprocessableEntity, "rule action: action must be an audit event type or a type family such as user:impersonation")
			return nil, 0, false
		}
	}
	if actor := ctx.FormTrim("actor"); actor != "" {
		f.ActorID = -1
		if u, err := user_model.GetUserByName(ctx, actor); err == nil {
			f.ActorID = u.ID
		}
	}
	if g := ctx.FormTrim("group"); g != "" && view == slithub_auditview.ViewInstance {
		f.GroupID = -1
		if u, err := user_model.GetUserByName(ctx, g); err == nil && u.IsOrganization() {
			f.GroupID = u.ID
		}
	}
	if r := ctx.FormTrim("repo"); r != "" && view != slithub_auditview.ViewProject {
		f.RepoID = -1
		if i := strings.LastIndexByte(r, '/'); i > 0 {
			if repo, err := repo_model.GetRepositoryByOwnerAndName(ctx, r[:i], r[i+1:]); err == nil {
				f.RepoID = repo.ID
			}
		}
	}
	since, ok := parseTime(ctx, "since")
	if !ok {
		return nil, 0, false
	}
	until, ok := parseTime(ctx, "until")
	if !ok {
		return nil, 0, false
	}
	if since != nil {
		f.Since = since.Unix()
	}
	if until != nil {
		f.Until = until.Unix()
	}
	var cursor int64
	if c := ctx.FormString("cursor"); c != "" {
		n, err := strconv.ParseInt(c, 10, 64)
		if err != nil || n <= 0 {
			ctx.APIError(http.StatusUnprocessableEntity, "cursor must be a positive integer")
			return nil, 0, false
		}
		cursor = n
	}
	return f, cursor, true
}

// listAuditEvents answers the three audit list endpoints (BR-GOV-02-018): X-Total-Count, and Link rel="next" with
// the keyset cursor when more rows exist (page links on the project endpoint without a cursor).
func listAuditEvents(ctx *context.APIContext, view string, scopeID int64) {
	f, cursor, ok := auditQuery(ctx, view, scopeID)
	if !ok {
		return
	}
	listOpts := utils.GetListOptions(ctx)
	page := listOpts.Page
	if view != slithub_auditview.ViewProject {
		page = 1 // the new endpoints page by cursor only
	}
	events, total, next, err := slithub_auditview.ListAPI(ctx, ctx.Doer, ctx.Req.RemoteAddr, f, cursor, page, listOpts.PageSize)
	if slithub_ratelimit.RespondAPI(ctx, err) {
		return
	}
	switch {
	case errors.Is(err, util.ErrNotExist):
		ctx.APIErrorNotFound()
		return
	case errors.Is(err, util.ErrPermissionDenied):
		ctx.APIError(http.StatusForbidden, err.Error())
		return
	case errors.Is(err, util.ErrInvalidArgument):
		ctx.APIError(http.StatusUnprocessableEntity, err.Error())
		return
	case err != nil:
		ctx.APIErrorInternal(err)
		return
	}
	switch {
	case cursor == 0 && view == slithub_auditview.ViewProject:
		ctx.SetLinkHeader(total, listOpts.PageSize) // F2 page links stay for v1
	case next > 0:
		q := ctx.Req.URL.Query()
		q.Set("cursor", strconv.FormatInt(next, 10))
		ctx.RespHeader().Set("Link", fmt.Sprintf(`<%s%s?%s>; rel="next"`, setting.AppURL, strings.TrimPrefix(ctx.Req.URL.Path, setting.AppSubURL+"/"), q.Encode()))
	}
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, events)
}

// GetAuditSchema serves the JSON Schema of audit event v1
func GetAuditSchema(ctx *context.APIContext) {
	// swagger:operation GET /audit/schema miscellaneous getAuditSchema
	// ---
	// summary: Get the JSON Schema of audit event v1
	// produces:
	// - application/json
	// responses:
	//   "200":
	//     description: JSON Schema (draft 2020-12) of AuditEventV1
	ctx.Resp.Header().Set("Content-Type", "application/json")
	ctx.Resp.WriteHeader(http.StatusOK)
	_, _ = ctx.Resp.Write(slithub_audit.SchemaV1)
}

// VerifyAuditChain verifies the audit hash chain
func VerifyAuditChain(ctx *context.APIContext) {
	// swagger:operation GET /admin/audit/verify admin adminVerifyAuditChain
	// ---
	// summary: Verify the audit hash chain
	// produces:
	// - application/json
	// responses:
	//   "200":
	//     "$ref": "#/responses/AuditVerifyReport"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	report, err := slithub_audit.VerifyChain(ctx, ctx.Doer)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, report)
}
