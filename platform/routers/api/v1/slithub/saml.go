// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_saml "gitea.dev/services/slithub/saml"
)

func samlError(ctx *context.APIContext, err error) {
	switch {
	case errors.Is(err, util.ErrPermissionDenied):
		ctx.APIError(http.StatusForbidden, err.Error())
	case errors.Is(err, util.ErrNotExist):
		ctx.APIError(http.StatusNotFound, err.Error())
	case errors.Is(err, util.ErrInvalidArgument):
		ctx.APIError(http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, util.ErrAlreadyExist):
		ctx.APIError(http.StatusConflict, err.Error())
	default:
		ctx.APIErrorInternal(err)
	}
}

func toSamlIdentity(id *slithub_saml.Identity) *api.SlithubSamlIdentity {
	return &api.SlithubSamlIdentity{SourceID: id.SourceID, Source: id.Source, NameID: id.NameID, Managed: id.Managed}
}

// AdminListSamlIdentities lists the SAML links of a user
func AdminListSamlIdentities(ctx *context.APIContext) {
	// swagger:operation GET /admin/users/{username}/saml_identities admin adminListSamlIdentities
	// ---
	// summary: List the SAML identities linked to a user
	// produces:
	// - application/json
	// parameters:
	// - name: username
	//   in: path
	//   description: username of the user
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
	//     "$ref": "#/responses/SlithubSamlIdentityList"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	listOptions := utils.GetListOptions(ctx)
	ids, total, err := slithub_saml.ListIdentities(ctx, ctx.Doer, ctx.ContextUser, listOptions)
	if err != nil {
		samlError(ctx, err)
		return
	}
	res := make([]*api.SlithubSamlIdentity, 0, len(ids))
	for _, id := range ids {
		res = append(res, toSamlIdentity(id))
	}
	ctx.SetLinkHeader(total, listOptions.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, res)
}

// AdminEditSamlIdentity changes the NameID of a user's SAML link
func AdminEditSamlIdentity(ctx *context.APIContext) {
	// swagger:operation PATCH /admin/users/{username}/saml_identities/{source_id} admin adminEditSamlIdentity
	// ---
	// summary: Change the NameID of a user's SAML identity
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: username
	//   in: path
	//   description: username of the user
	//   type: string
	//   required: true
	// - name: source_id
	//   in: path
	//   description: ID of the SAML authentication source
	//   type: integer
	//   format: int64
	//   required: true
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubEditSamlIdentityOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSamlIdentity"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubEditSamlIdentityOption](ctx)
	id, err := slithub_saml.ChangeNameID(ctx, ctx.Doer, ctx.ContextUser, ctx.PathParamInt64("source_id"), form.NameID)
	if err != nil {
		samlError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, toSamlIdentity(id))
}
