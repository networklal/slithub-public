// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"
)

func ipAllowEntryJSON(e *slithub_ipallow_model.Entry) *api.SlithubIPAllowEntry {
	return &api.SlithubIPAllowEntry{ID: e.ID, CIDR: e.CIDR, Description: e.Description, CreatedAt: e.CreatedUnix.AsTime().UTC()}
}

func ipAllowError(ctx *context.APIContext, err error) {
	if e, ok := slithub_ipallow.AsError(err); ok {
		ctx.APIError(e.Status, e.Msg)
		return
	}
	ctx.APIErrorInternal(err)
}

func ipAllowList(ctx *context.APIContext, ownerID int64) {
	list, err := slithub_ipallow.List(ctx, ctx.Doer, ownerID)
	if err != nil {
		ipAllowError(ctx, err)
		return
	}
	opts := utils.GetListOptions(ctx)
	total := int64(len(list))
	// shortcut: a list holds a handful of ranges, so the page is cut in memory
	start, end := opts.GetSkipTake()
	if start > len(list) {
		start = len(list)
	}
	end = min(start+end, len(list))
	out := make([]*api.SlithubIPAllowEntry, 0, end-start)
	for _, e := range list[start:end] {
		out = append(out, ipAllowEntryJSON(e))
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, out)
}

func ipAllowAdd(ctx *context.APIContext, ownerID int64) {
	form := web.GetForm[*api.SlithubIPAllowOption](ctx)
	e, err := slithub_ipallow.Add(ctx, ctx.Doer, ownerID, form.CIDR, form.Description)
	if err != nil {
		ipAllowError(ctx, err)
		return
	}
	ctx.JSON(http.StatusCreated, ipAllowEntryJSON(e))
}

func ipAllowRemove(ctx *context.APIContext, ownerID int64) {
	if _, err := slithub_ipallow.Remove(ctx, ctx.Doer, ownerID, ctx.PathParamInt64("id")); err != nil {
		ipAllowError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

func ipAllowCheck(ctx *context.APIContext, ownerID int64) {
	form := web.GetForm[*api.SlithubIPAllowCheckOption](ctx)
	allowed, err := slithub_ipallow.Check(ctx, ctx.Doer, ownerID, form.Address)
	if err != nil {
		ipAllowError(ctx, err)
		return
	}
	inForce, err := slithub_ipallow.InForce(ctx, ownerID)
	if err != nil {
		ipAllowError(ctx, err)
		return
	}
	addr, _ := slithub_ipallow.ParseAddr(form.Address)
	ctx.JSON(http.StatusOK, &api.SlithubIPAllowCheck{Address: addr, Allowed: allowed, InForce: inForce, YourAddress: slithub_ipallow.AddrFrom(ctx)})
}

// ListOrgIPAllow lists the IP allow list of an organisation
func ListOrgIPAllow(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/ip_allowlist organization orgListIPAllow
	// ---
	// summary: List the IP allow list of an organisation (BR-ORG-04-018)
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   type: string
	//   required: true
	// - name: page
	//   in: query
	//   type: integer
	// - name: limit
	//   in: query
	//   type: integer
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubIPAllowEntryList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	ipAllowList(ctx, ctx.Org.Organization.ID)
}

// AddOrgIPAllow adds a range to the IP allow list of an organisation
func AddOrgIPAllow(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/ip_allowlist organization orgAddIPAllow
	// ---
	// summary: Add a range to the IP allow list of an organisation (BR-ORG-04-018)
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubIPAllowOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubIPAllowEntry"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	ipAllowAdd(ctx, ctx.Org.Organization.ID)
}

// RemoveOrgIPAllow removes a range from the IP allow list of an organisation
func RemoveOrgIPAllow(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/ip_allowlist/{id} organization orgRemoveIPAllow
	// ---
	// summary: Remove a range from the IP allow list of an organisation (BR-ORG-04-018)
	// parameters:
	// - name: org
	//   in: path
	//   type: string
	//   required: true
	// - name: id
	//   in: path
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	ipAllowRemove(ctx, ctx.Org.Organization.ID)
}

// CheckOrgIPAllow decides on an address with the IP allow lists of an organisation
func CheckOrgIPAllow(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/ip_allowlist/check organization orgCheckIPAllow
	// ---
	// summary: Check whether an address would be allowed by the IP allow lists of an organisation (BR-ORG-04-018)
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubIPAllowCheckOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubIPAllowCheck"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	ipAllowCheck(ctx, ctx.Org.Organization.ID)
}

// ListAdminIPAllow lists the instance IP allow list
func ListAdminIPAllow(ctx *context.APIContext) {
	// swagger:operation GET /admin/ip_allowlist admin adminListIPAllow
	// ---
	// summary: List the instance IP allow list (BR-ORG-04-018)
	// produces:
	// - application/json
	// parameters:
	// - name: page
	//   in: query
	//   type: integer
	// - name: limit
	//   in: query
	//   type: integer
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubIPAllowEntryList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	ipAllowList(ctx, 0)
}

// AddAdminIPAllow adds a range to the instance IP allow list
func AddAdminIPAllow(ctx *context.APIContext) {
	// swagger:operation POST /admin/ip_allowlist admin adminAddIPAllow
	// ---
	// summary: Add a range to the instance IP allow list (BR-ORG-04-018)
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubIPAllowOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubIPAllowEntry"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	ipAllowAdd(ctx, 0)
}

// RemoveAdminIPAllow removes a range from the instance IP allow list
func RemoveAdminIPAllow(ctx *context.APIContext) {
	// swagger:operation DELETE /admin/ip_allowlist/{id} admin adminRemoveIPAllow
	// ---
	// summary: Remove a range from the instance IP allow list (BR-ORG-04-018)
	// parameters:
	// - name: id
	//   in: path
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	ipAllowRemove(ctx, 0)
}

// CheckAdminIPAllow answers whether the instance IP allow list holds an address
func CheckAdminIPAllow(ctx *context.APIContext) {
	// swagger:operation POST /admin/ip_allowlist/check admin adminCheckIPAllow
	// ---
	// summary: Check whether the instance IP allow list holds an address (BR-ORG-04-018)
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubIPAllowCheckOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubIPAllowCheck"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "422":
	//     "$ref": "#/responses/validationError"
	ipAllowCheck(ctx, 0)
}
