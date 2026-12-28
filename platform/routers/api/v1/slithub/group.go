// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	"gitea.dev/models/organization"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_group "gitea.dev/services/slithub/group"
	slithub_grouptransfer "gitea.dev/services/slithub/grouptransfer"
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"
)

// ListSubgroups lists the subgroups of an organisation the caller may see
func ListSubgroups(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/subgroups organization slithubListSubgroups
	// ---
	// summary: List the subgroups of a group
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: internal name of the group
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
	//     "$ref": "#/responses/SlithubGroupList"
	//   "404":
	//     "$ref": "#/responses/notFound"
	opts := utils.GetListOptions(ctx)
	orgs, total, err := slithub_group.ListSubgroups(ctx, ctx.Doer, ctx.Org.Organization, ctx.PublicOnly, opts)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	res := make([]*api.SlithubGroup, 0, len(orgs))
	for _, o := range orgs {
		res = append(res, slithub_group.ToAPI(o))
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, res)
}

// CreateSubgroup creates a subgroup of an organisation
func CreateSubgroup(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/subgroups organization slithubCreateSubgroup
	// ---
	// summary: Create a subgroup
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: internal name of the parent group
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubCreateSubgroupOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubGroup"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubCreateSubgroupOption](ctx)
	vis, err := slithub_group.ParseVisibility(form.Visibility)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	org, err := slithub_group.CreateSubgroup(ctx, ctx.Doer, ctx.Org.Organization, slithub_group.CreateOptions{Segment: form.Name, Visibility: vis})
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusCreated, slithub_group.ToAPI(org))
}

// MoveGroup moves or renames a subgroup
func MoveGroup(ctx *context.APIContext) {
	// swagger:operation PATCH /orgs/{org}/group organization slithubMoveGroup
	// ---
	// summary: Move or rename a subgroup
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: internal name of the subgroup
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubMoveGroupOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubGroup"
	//   "202":
	//     "$ref": "#/responses/SlithubGroupTransfer"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubMoveGroupOption](ctx)
	if form.Name == "" && form.Parent == "" && !form.TopLevel {
		ctx.APIError(http.StatusUnprocessableEntity, "body: rule format: name or parent is required")
		return
	}
	if form.TopLevel && form.Parent != "" {
		ctx.APIError(http.StatusUnprocessableEntity, "body: rule format: parent and top_level exclude each other")
		return
	}
	group := ctx.Org.Organization
	curParent := slithub_group.ToAPI(group).ParentID
	parent := group
	if form.Parent != "" {
		p, err := organization.GetOrgByName(ctx, form.Parent)
		if organization.IsErrOrgNotExist(err) {
			ctx.APIErrorAuto(util.ErrNotExist)
			return
		} else if err != nil {
			ctx.APIErrorInternal(err)
			return
		}
		parent = p
	} else if curParent != 0 {
		p, err := loadParent(ctx, curParent)
		if errors.Is(err, util.ErrNotExist) {
			ctx.APIErrorAuto(err)
			return
		} else if err != nil {
			ctx.APIErrorInternal(err)
			return
		}
		parent = p
	} // a root keeps parent = group: the service answers 403 or 422 rule root
	if form.TopLevel || (form.Parent != "" && parent.ID != curParent) { // a parent change or conversion is queued (BR-ORG-01-034)
		transferGroup(ctx, form, group, parent)
		return
	}
	if err := slithub_group.MoveGroup(ctx, ctx.Doer, group, parent, form.Name); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, slithub_group.ToAPI(group))
}

// transferGroup queues a parent change (parent) or, with top_level, a conversion to a top-level group; 202 with the job.
func transferGroup(ctx *context.APIContext, form *api.SlithubMoveGroupOption, group, parent *organization.Organization) {
	opts := slithub_grouptransfer.TransferOptions{NewName: form.Name}
	if !form.TopLevel {
		if err := slithub_group.CheckVisible(ctx, ctx.Doer, parent); err != nil {
			ctx.APIErrorAuto(err)
			return
		}
		if r := slithub_ssoenforce.RefuseCreate(ctx, ctx.Data, nil, ctx.Doer, parent.AsUser()); r != nil { // D-152
			ctx.APIError(r.Code, r.Message)
			return
		}
		opts.NewParent = parent
	}
	job, err := slithub_grouptransfer.RequestTransfer(ctx, ctx.Doer, group, opts)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusAccepted, slithub_grouptransfer.ToAPI(ctx, job))
}

// GroupVisible answers 404 before binding when the caller may not see the organisation (X-06, R6).
func GroupVisible(ctx *context.APIContext) {
	if err := slithub_group.CheckVisible(ctx, ctx.Doer, ctx.Org.Organization); err != nil {
		ctx.APIErrorNotFound() // the body of a missing organisation // slithub: BR-IAM-04-001
	}
}

// loadParent loads the current parent of a group; a missing organisation is util.ErrNotExist (404, X-06).
func loadParent(ctx *context.APIContext, id int64) (*organization.Organization, error) {
	p, err := organization.GetOrgByID(ctx, id)
	if organization.IsErrOrgNotExist(err) {
		return nil, util.ErrNotExist
	}
	return p, err
}
