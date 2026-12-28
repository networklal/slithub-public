// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_oauthapproval "gitea.dev/services/slithub/oauthapproval"
)

func oauthAccessEntry(e *slithub_oauthapproval.QueueEntry) *api.SlithubOAuthAccessEntry {
	out := &api.SlithubOAuthAccessEntry{AppID: e.AppID, Name: e.Name, Owner: e.Owner, Members: e.Members, State: e.State, Requests: []*api.SlithubOAuthAccessRequest{}}
	for _, r := range e.Requests {
		out.Requests = append(out.Requests, &api.SlithubOAuthAccessRequest{Requester: r.Requester, Reason: r.Reason, CreatedAt: r.Created})
	}
	return out
}

// oauthAccessAnswer answers the row of appID; ownOnly keeps only the doer's requests (a member sees no other names).
func oauthAccessAnswer(ctx *context.APIContext, status int, appID int64, ownOnly bool) {
	e, err := slithub_oauthapproval.Entry(ctx, ctx.Org.Organization.AsUser(), appID)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	if ownOnly {
		own := []*slithub_oauthapproval.QueueRequest{}
		for _, r := range e.Requests {
			if r.RequesterID == ctx.Doer.ID {
				own = append(own, r)
			}
		}
		e.Requests = own
	}
	ctx.JSON(status, oauthAccessEntry(e))
}

// OrgListOAuthAccess lists the OAuth application queue of an organisation (contract S42 section 4.4, BR-IAM-05-015)
func OrgListOAuthAccess(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/oauth_access organization slithubOrgListOAuthAccess
	// ---
	// summary: List the OAuth applications members authorised, with their approval state and requests (owners only)
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: page
	//   in: query
	//   description: page number of results to return (1-based)
	//   type: integer
	// - name: limit
	//   in: query
	//   description: page size of results
	//   type: integer
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubOAuthAccessEntryList"
	//   "404":
	//     "$ref": "#/responses/notFound"
	queue, err := slithub_oauthapproval.Queue(ctx, ctx.Doer, ctx.Org.Organization.AsUser())
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	opts := utils.GetListOptions(ctx)
	total := int64(len(queue))
	start, end := 0, len(queue)
	if opts.PageSize > 0 { // shortcut: paged after the in-memory merge (D5)
		start = min(max(opts.Page-1, 0)*opts.PageSize, len(queue))
		end = min(start+opts.PageSize, len(queue))
	}
	out := make([]*api.SlithubOAuthAccessEntry, 0, end-start)
	for _, e := range queue[start:end] {
		out = append(out, oauthAccessEntry(e))
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, out)
}

// OrgDecideOAuthAccess approves, denies or revokes an OAuth application (contract S42 section 4.5)
func OrgDecideOAuthAccess(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/oauth_access/{app_id}/{decision} organization slithubOrgDecideOAuthAccess
	// ---
	// summary: Approve, deny or revoke an OAuth application for an organisation (owners only)
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: app_id
	//   in: path
	//   description: id of the OAuth2 application
	//   type: integer
	//   format: int64
	//   required: true
	// - name: decision
	//   in: path
	//   description: approve, deny or revoke
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubOAuthAccessEntry"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	appID := ctx.PathParamInt64("app_id")
	if err := slithub_oauthapproval.Decide(ctx, ctx.Doer, ctx.Org.Organization.AsUser(), appID, ctx.PathParam("decision")); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	oauthAccessAnswer(ctx, http.StatusOK, appID, false)
}

// OrgRequestOAuthAccess files a member request for an OAuth application approval (contract S42 section 4.6)
func OrgRequestOAuthAccess(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/oauth_access/requests organization slithubOrgRequestOAuthAccess
	// ---
	// summary: Request approval of an OAuth application the member authorised
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubOAuthAccessRequestOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubOAuthAccessEntry"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubOAuthAccessRequestOption](ctx)
	if _, err := slithub_oauthapproval.RequestApproval(ctx, ctx.Doer, ctx.Org.Organization.AsUser(), form.AppID, form.Reason); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	oauthAccessAnswer(ctx, http.StatusCreated, form.AppID, true)
}
