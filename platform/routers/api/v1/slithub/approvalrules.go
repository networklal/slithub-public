// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	mergerule_model "gitea.dev/models/slithub/mergerule"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_mergerule "gitea.dev/services/slithub/mergerule"
)

// approvalRuleError answers a refusal of the rule service with its status and text; anything else is internal.
func approvalRuleError(ctx *context.APIContext, err error) {
	switch {
	case errors.Is(err, util.ErrPermissionDenied):
		ctx.APIError(http.StatusForbidden, err.Error())
	case errors.Is(err, util.ErrNotExist):
		ctx.APIErrorNotFound()
	case errors.Is(err, util.ErrAlreadyExist):
		ctx.APIError(http.StatusConflict, err.Error())
	case errors.Is(err, util.ErrUnprocessableContent):
		ctx.APIError(http.StatusUnprocessableEntity, err.Error())
	default:
		ctx.APIErrorInternal(err)
	}
}

func approvalRuleJSON(ctx *context.APIContext, status int, rule *mergerule_model.Rule) {
	v, err := slithub_mergerule.View(ctx, ctx.Repo.Repository, rule)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.JSON(status, v)
}

// ListApprovalRules lists the approval rules of a repository
func ListApprovalRules(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/approval_rules repository slithubListApprovalRules
	// ---
	// summary: List the approval rules of a repository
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
	//     "$ref": "#/responses/SlithubApprovalRuleList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	rules, err := slithub_mergerule.List(ctx, ctx.Doer, ctx.Repo.Repository)
	if err != nil {
		approvalRuleError(ctx, err)
		return
	}
	opts := utils.GetListOptions(ctx)
	res := []*api.SlithubApprovalRule{}
	for _, rule := range util.PaginateSlice(rules, opts.Page, opts.PageSize) {
		v, err := slithub_mergerule.View(ctx, ctx.Repo.Repository, rule)
		if err != nil {
			ctx.APIErrorInternal(err)
			return
		}
		res = append(res, v)
	}
	ctx.SetLinkHeader(int64(len(rules)), opts.PageSize)
	ctx.SetTotalCountHeader(int64(len(rules)))
	ctx.JSON(http.StatusOK, res)
}

// GetApprovalRule returns one approval rule
func GetApprovalRule(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/approval_rules/{id} repository slithubGetApprovalRule
	// ---
	// summary: Get an approval rule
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
	// - name: id
	//   in: path
	//   description: id of the rule
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubApprovalRule"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	rule, err := slithub_mergerule.Get(ctx, ctx.Doer, ctx.Repo.Repository, ctx.PathParamInt64("id"))
	if err != nil {
		approvalRuleError(ctx, err)
		return
	}
	approvalRuleJSON(ctx, http.StatusOK, rule)
}

// CreateApprovalRule creates an approval rule
func CreateApprovalRule(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/approval_rules repository slithubCreateApprovalRule
	// ---
	// summary: Create an approval rule
	// consumes:
	// - application/json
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
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubCreateApprovalRuleOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubApprovalRule"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/error"
	//   "422":
	//     "$ref": "#/responses/validationError"
	//   "423":
	//     "$ref": "#/responses/repoArchivedError"
	f := web.GetForm[*api.SlithubCreateApprovalRuleOption](ctx)
	opts := slithub_mergerule.Options{RequiredApprovals: f.RequiredApprovals, Branches: &f.Branches, Users: &f.Users, Teams: &f.Teams}
	if f.Name != "" {
		opts.Name = &f.Name
	}
	rule, err := slithub_mergerule.Create(ctx, ctx.Doer, ctx.Repo.Repository, opts)
	if err != nil {
		approvalRuleError(ctx, err)
		return
	}
	approvalRuleJSON(ctx, http.StatusCreated, rule)
}

// EditApprovalRule changes an approval rule
func EditApprovalRule(ctx *context.APIContext) {
	// swagger:operation PATCH /repos/{owner}/{repo}/approval_rules/{id} repository slithubEditApprovalRule
	// ---
	// summary: Change an approval rule
	// consumes:
	// - application/json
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
	// - name: id
	//   in: path
	//   description: id of the rule
	//   type: integer
	//   format: int64
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubEditApprovalRuleOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubApprovalRule"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/error"
	//   "422":
	//     "$ref": "#/responses/validationError"
	//   "423":
	//     "$ref": "#/responses/repoArchivedError"
	rule, err := slithub_mergerule.Update(ctx, ctx.Doer, ctx.Repo.Repository, ctx.PathParamInt64("id"), *web.GetForm[*api.SlithubEditApprovalRuleOption](ctx))
	if err != nil {
		approvalRuleError(ctx, err)
		return
	}
	approvalRuleJSON(ctx, http.StatusOK, rule)
}

// DeleteApprovalRule deletes an approval rule
func DeleteApprovalRule(ctx *context.APIContext) {
	// swagger:operation DELETE /repos/{owner}/{repo}/approval_rules/{id} repository slithubDeleteApprovalRule
	// ---
	// summary: Delete an approval rule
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
	// - name: id
	//   in: path
	//   description: id of the rule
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
	//   "423":
	//     "$ref": "#/responses/repoArchivedError"
	if err := slithub_mergerule.Delete(ctx, ctx.Doer, ctx.Repo.Repository, ctx.PathParamInt64("id")); err != nil {
		approvalRuleError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}
