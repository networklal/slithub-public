// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package scim holds the SCIM 2.0 handlers of contract S24 under /api/v1/scim/v2 (BR-IAM-03-015 to -018). Bodies
// follow RFC 7643 and RFC 7644 (camelCase, application/scim+json, D6); guard errors keep the upstream body.
package scim

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/tokenscope"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/routers/api/v1/slithub"
	"gitea.dev/services/context"
	slithub_auth "gitea.dev/services/slithub/auth"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
	slithub_scim "gitea.dev/services/slithub/scim"
)

// maxBody bounds a request body (D6; robustness constant, A-50).
const maxBody = 1 << 20

const contentType = "application/scim+json; charset=utf-8"

// RateLimit counts each SCIM request on ratelimit.scim_api (D9).
func RateLimit(ctx *context.APIContext) {
	if _, err := slithub_ratelimit.Hit("scim_api", slithub_ratelimit.ClientKey(ctx.Doer, ctx.Req.RemoteAddr)); err != nil {
		if !slithub_ratelimit.RespondAPI(ctx, err) {
			ctx.APIErrorInternal(err)
		}
	}
}

// RequireTwoFactorOrSCIMToken guards /api/v1/scim/v2: the SCIM token Bot using the token of the token row passes
// without a second factor; everyone else takes the administrator two-factor guard (X11-24, D-83).
func RequireTwoFactorOrSCIMToken(ctx *context.APIContext) {
	ok, err := slithub_auth.SCIMTokenRequest(ctx, ctx.Doer, tokenscope.CredentialTokenID(ctx.Data))
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	if ok {
		return
	}
	slithub.AdminTwoFactorOK(ctx)
}

// RefuseSudo answers 403 and returns true when the doer is the SCIM token account (X11-24, D-83).
func RefuseSudo(ctx *context.APIContext) bool {
	if !slithub_auth.IsSCIMBot(ctx, ctx.Doer) {
		return false
	}
	ctx.JSON(http.StatusForbidden, context.APIError{
		Message: "sudo: rule scim_bot: the SCIM token account cannot use sudo",
		URL:     setting.AppURL + "-/admin/auths",
	})
	return true
}

func respond(ctx *context.APIContext, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.Resp.Header().Set("Content-Type", contentType)
	ctx.Resp.WriteHeader(status)
	_, _ = ctx.Resp.Write(b)
}

func respondSCIMError(ctx *context.APIContext, status int, typ, detail string) {
	respond(ctx, status, &api.SlithubSCIMError{Schemas: []string{slithub_scim.SchemaError}, Status: strconv.Itoa(status), ScimType: typ, Detail: detail})
}

// respondErr maps a service error to the RFC 7644 3.12 body.
func respondErr(ctx *context.APIContext, err error) {
	var se *slithub_scim.Error
	switch {
	case errors.As(err, &se):
		respondSCIMError(ctx, se.Status, se.Type, se.Detail)
	case errors.Is(err, util.ErrPermissionDenied):
		respondSCIMError(ctx, http.StatusForbidden, "", "doer: rule site_admin: SCIM needs a site administrator")
	case errors.Is(err, util.ErrNotExist):
		respondSCIMError(ctx, http.StatusNotFound, "", "id: rule exists: resource not found")
	case user_model.IsErrUserAlreadyExist(err):
		logUpstream(ctx, err)
		respondSCIMError(ctx, http.StatusConflict, "uniqueness", "userName: rule unique: the derived username is taken")
	case db.IsErrNameReserved(err), db.IsErrNamePatternNotAllowed(err), db.IsErrNameCharsNotAllowed(err):
		logUpstream(ctx, err)
		respondSCIMError(ctx, http.StatusBadRequest, "invalidValue", "userName: rule valid: the derived username is not allowed")
	case errors.Is(err, util.ErrAlreadyExist):
		logUpstream(ctx, err)
		respondSCIMError(ctx, http.StatusConflict, "uniqueness", "id: rule unique: the resource already exists")
	case errors.Is(err, util.ErrInvalidArgument), errors.Is(err, util.ErrUnprocessableContent):
		logUpstream(ctx, err)
		respondSCIMError(ctx, http.StatusBadRequest, "invalidValue", "value: rule valid: the value is not accepted")
	default:
		ctx.APIErrorInternal(err)
	}
}

// logUpstream keeps the upstream error text in the log, never in the response (X11-23).
func logUpstream(ctx *context.APIContext, err error) {
	log.Info("scim: upstream error on %s: %v", ctx.Req.URL.Path, err)
}

// readBody decodes a SCIM request body into v; false after an error response.
func readBody(ctx *context.APIContext, v any) bool {
	if ct := ctx.Req.Header.Get("Content-Type"); ct != "" {
		mt, _, _ := mime.ParseMediaType(ct)
		if mt != "application/scim+json" && mt != "application/json" {
			respondSCIMError(ctx, http.StatusBadRequest, "invalidSyntax", "Content-Type: rule media_type: use application/scim+json or application/json")
			return false
		}
	}
	b, err := io.ReadAll(http.MaxBytesReader(ctx.Resp, ctx.Req.Body, maxBody))
	if err != nil {
		respondSCIMError(ctx, http.StatusBadRequest, "invalidSyntax", "body: rule max_size: the body is unreadable or too large")
		return false
	}
	if err := json.Unmarshal(b, v); err != nil {
		respondSCIMError(ctx, http.StatusBadRequest, "invalidSyntax", "body: rule json: the body is not valid JSON")
		return false
	}
	return true
}

// idParam reads {id}; false after a 404.
func idParam(ctx *context.APIContext) (int64, bool) {
	id, err := strconv.ParseInt(ctx.PathParam("id"), 10, 64)
	if err != nil || id <= 0 {
		respondSCIMError(ctx, http.StatusNotFound, "", "id: rule exists: resource not found")
		return 0, false
	}
	return id, true
}

// paging reads startIndex and count (RFC 7644 3.4.2.4); a missing count is -1 (the scim.page_max cap).
func paging(ctx *context.APIContext) (int, int) {
	count := -1
	if s := ctx.FormString("count"); s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			count = max(n, 0)
		}
	}
	return ctx.FormInt("startIndex"), count
}

// ServiceProviderConfig answers the IdP's test request (018 #2).
func ServiceProviderConfig(ctx *context.APIContext) {
	// swagger:operation GET /scim/v2/ServiceProviderConfig scim scimServiceProviderConfig
	// ---
	// summary: SCIM service provider configuration (RFC 7643 section 5)
	// produces:
	// - application/scim+json
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSCIMServiceProviderConfig"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	respond(ctx, http.StatusOK, &api.SlithubSCIMServiceProviderConfig{
		Schemas: []string{slithub_scim.SchemaSPConfig},
		Patch:   api.SlithubSCIMSupported{Supported: true},
		Filter:  api.SlithubSCIMFilterConfig{Supported: true, MaxResults: registry.Int(registry.KeySCIMPageMax, registry.Scope{Kind: registry.ScopeInstance})},
		AuthenticationSchemes: []api.SlithubSCIMAuthScheme{{
			Type: "oauthbearertoken", Name: "OAuth Bearer Token", Description: "The SCIM token generated on /-/admin/auths", Primary: true,
		}},
	})
}

// ResourceTypes lists User and Group (018 #2).
func ResourceTypes(ctx *context.APIContext) {
	// swagger:operation GET /scim/v2/ResourceTypes scim scimResourceTypes
	// ---
	// summary: SCIM resource types (RFC 7643 section 6)
	// produces:
	// - application/scim+json
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSCIMListResponse"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	res := []any{
		&api.SlithubSCIMResourceType{Schemas: []string{slithub_scim.SchemaResType}, ID: "User", Name: "User", Endpoint: "/Users", Schema: slithub_scim.SchemaUser},
		&api.SlithubSCIMResourceType{Schemas: []string{slithub_scim.SchemaResType}, ID: "Group", Name: "Group", Endpoint: "/Groups", Schema: slithub_scim.SchemaGroup},
	}
	respond(ctx, http.StatusOK, &api.SlithubSCIMListResponse{Schemas: []string{slithub_scim.SchemaList}, TotalResults: int64(len(res)), StartIndex: 1, ItemsPerPage: len(res), Resources: res})
}
