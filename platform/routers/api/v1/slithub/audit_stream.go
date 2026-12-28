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
	slithub_stream "gitea.dev/services/slithub/stream"
)

// streamError maps the audit stream service errors to the R6 answers.
func streamError(ctx *context.APIContext, err error) {
	switch {
	case errors.Is(err, util.ErrInvalidArgument):
		ctx.APIError(http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, util.ErrNotExist):
		ctx.APIErrorNotFound()
	case errors.Is(err, util.ErrPermissionDenied):
		ctx.APIError(http.StatusForbidden, "only a site administrator or a group owner can manage audit streams")
	default:
		ctx.APIErrorInternal(err)
	}
}

func listStreams(ctx *context.APIContext, org *organization.Organization) {
	opts := utils.GetListOptions(ctx)
	res, total, err := slithub_stream.List(ctx, ctx.Doer, org, opts)
	if err != nil {
		streamError(ctx, err)
		return
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, res)
}

func createStream(ctx *context.APIContext, org *organization.Organization) {
	res, err := slithub_stream.Create(ctx, ctx.Doer, org, *web.GetForm[*api.SlithubCreateAuditStreamOption](ctx))
	if err != nil {
		streamError(ctx, err)
		return
	}
	ctx.JSON(http.StatusCreated, res)
}

func getStream(ctx *context.APIContext, org *organization.Organization) {
	res, err := slithub_stream.Get(ctx, ctx.Doer, org, ctx.PathParamInt64("id"))
	if err != nil {
		streamError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, res)
}

func editStream(ctx *context.APIContext, org *organization.Organization) {
	res, err := slithub_stream.Update(ctx, ctx.Doer, org, ctx.PathParamInt64("id"), *web.GetForm[*api.SlithubEditAuditStreamOption](ctx))
	if err != nil {
		streamError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, res)
}

func deleteStream(ctx *context.APIContext, org *organization.Organization) {
	if err := slithub_stream.Delete(ctx, ctx.Doer, org, ctx.PathParamInt64("id")); err != nil {
		streamError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

func rotateStreamSecret(ctx *context.APIContext, org *organization.Organization) {
	res, err := slithub_stream.RotateSecret(ctx, ctx.Doer, org, ctx.PathParamInt64("id"))
	if err != nil {
		streamError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, res)
}

// ListInstanceAuditStreams lists the instance audit stream receivers
func ListInstanceAuditStreams(ctx *context.APIContext) {
	// swagger:operation GET /admin/audit/streams admin adminListAuditStreams
	// ---
	// summary: Lists the instance audit stream receivers
	// produces:
	// - application/json
	// parameters:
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
	//     "$ref": "#/responses/SlithubAuditStreamList"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	listStreams(ctx, nil)
}

// CreateInstanceAuditStream registers an instance audit stream receiver; the answer carries the signing secret once
func CreateInstanceAuditStream(ctx *context.APIContext) {
	// swagger:operation POST /admin/audit/streams admin adminCreateAuditStream
	// ---
	// summary: Registers an instance audit stream receiver; the answer carries the signing secret once
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubCreateAuditStreamOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubAuditStream"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	createStream(ctx, nil)
}

// GetInstanceAuditStream shows one instance audit stream receiver and its delivery status
func GetInstanceAuditStream(ctx *context.APIContext) {
	// swagger:operation GET /admin/audit/streams/{id} admin adminGetAuditStream
	// ---
	// summary: Shows one instance audit stream receiver and its delivery status
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: receiver ID
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAuditStream"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	getStream(ctx, nil)
}

// EditInstanceAuditStream changes an instance audit stream receiver; active true also resumes a paused receiver
func EditInstanceAuditStream(ctx *context.APIContext) {
	// swagger:operation PATCH /admin/audit/streams/{id} admin adminEditAuditStream
	// ---
	// summary: Changes an instance audit stream receiver; active true also resumes a paused receiver
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: receiver ID
	//   type: integer
	//   format: int64
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubEditAuditStreamOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAuditStream"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	editStream(ctx, nil)
}

// DeleteInstanceAuditStream deletes an instance audit stream receiver
func DeleteInstanceAuditStream(ctx *context.APIContext) {
	// swagger:operation DELETE /admin/audit/streams/{id} admin adminDeleteAuditStream
	// ---
	// summary: Deletes an instance audit stream receiver
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: receiver ID
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	deleteStream(ctx, nil)
}

// RotateInstanceAuditStreamSecret replaces the signing secret of an instance audit stream receiver; the answer carries the new secret once
func RotateInstanceAuditStreamSecret(ctx *context.APIContext) {
	// swagger:operation POST /admin/audit/streams/{id}/rotate_secret admin adminRotateAuditStreamSecret
	// ---
	// summary: Replaces the signing secret of an instance audit stream receiver; the answer carries the new secret once
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: receiver ID
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAuditStream"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	rotateStreamSecret(ctx, nil)
}

// ListOrgAuditStreams lists the group's audit stream receivers
func ListOrgAuditStreams(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/audit/streams organization orgListAuditStreams
	// ---
	// summary: Lists the group's audit stream receivers
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the group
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
	//     "$ref": "#/responses/SlithubAuditStreamList"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	listStreams(ctx, ctx.Org.Organization)
}

// CreateOrgAuditStream registers a group audit stream receiver; the answer carries the signing secret once
func CreateOrgAuditStream(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/audit/streams organization orgCreateAuditStream
	// ---
	// summary: Registers a group audit stream receiver; the answer carries the signing secret once
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the group
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubCreateAuditStreamOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubAuditStream"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	createStream(ctx, ctx.Org.Organization)
}

// GetOrgAuditStream shows one group's audit stream receiver and its delivery status
func GetOrgAuditStream(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/audit/streams/{id} organization orgGetAuditStream
	// ---
	// summary: Shows one group's audit stream receiver and its delivery status
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the group
	//   type: string
	//   required: true
	// - name: id
	//   in: path
	//   description: receiver ID
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAuditStream"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	getStream(ctx, ctx.Org.Organization)
}

// EditOrgAuditStream changes a group audit stream receiver; active true also resumes a paused receiver
func EditOrgAuditStream(ctx *context.APIContext) {
	// swagger:operation PATCH /orgs/{org}/audit/streams/{id} organization orgEditAuditStream
	// ---
	// summary: Changes a group audit stream receiver; active true also resumes a paused receiver
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the group
	//   type: string
	//   required: true
	// - name: id
	//   in: path
	//   description: receiver ID
	//   type: integer
	//   format: int64
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubEditAuditStreamOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAuditStream"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	editStream(ctx, ctx.Org.Organization)
}

// DeleteOrgAuditStream deletes a group audit stream receiver
func DeleteOrgAuditStream(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/audit/streams/{id} organization orgDeleteAuditStream
	// ---
	// summary: Deletes a group audit stream receiver
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the group
	//   type: string
	//   required: true
	// - name: id
	//   in: path
	//   description: receiver ID
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	deleteStream(ctx, ctx.Org.Organization)
}

// RotateOrgAuditStreamSecret replaces the signing secret of a group audit stream receiver; the answer carries the new secret once
func RotateOrgAuditStreamSecret(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/audit/streams/{id}/rotate_secret organization orgRotateAuditStreamSecret
	// ---
	// summary: Replaces the signing secret of a group audit stream receiver; the answer carries the new secret once
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the group
	//   type: string
	//   required: true
	// - name: id
	//   in: path
	//   description: receiver ID
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAuditStream"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	rotateStreamSecret(ctx, ctx.Org.Organization)
}
