// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package graphql serves POST /api/graphql over the slithub service functions (F8).
package graphql

import (
	stdctx "context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic" // slithub: BR-CR-09-008

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/session"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/web"
	"gitea.dev/routers/common"
	auth_service "gitea.dev/services/auth"
	"gitea.dev/services/context"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"

	gqlgo "github.com/graph-gophers/graphql-go"
)

//go:embed schema.graphql
var sdl string

// Error codes of extensions.code (D4).
const (
	codeUnauthenticated = "UNAUTHENTICATED"
	codeForbidden       = "FORBIDDEN"
	codeNotFound        = "NOT_FOUND"
	codeUnprocessable   = "UNPROCESSABLE"
	codeInternal        = "INTERNAL"
	codeRateLimited     = "RATE_LIMITED" // a per-action limit refused the mutation (A-40, X4-24)
)

// Routes is the router mounted at /api/graphql.
func Routes() *web.Router {
	m := web.NewRouter()
	m.AfterRouting(common.MustInitSessioner(), context.APIContexter(), common.AuditOrigin(audit_model.OriginAPI), authenticate, slithub_ratelimit.APIMiddleware)
	m.Post("/", Serve)
	return m
}

var crossOriginProtection = http.NewCrossOriginProtection()

// authenticate signs the caller in with a token or the browser session (D2).
func authenticate(ctx *context.APIContext) {
	sess := session.GetContextSession(ctx.Req)
	ar, err := common.AuthShared(ctx.Base, sess, auth_service.NewGroup(&auth_service.OAuth2{}, &auth_service.Session{}))
	if err != nil || ar.Doer == nil {
		writeError(ctx, http.StatusUnauthorized, codeUnauthenticated, "sign-in required")
		return
	}
	check := common.CheckSignedInUser(ar.Doer, sess)
	if check.LoginIsProhibited || check.NeedActivateAccount || check.NeedChangePassword {
		writeError(ctx, http.StatusForbidden, codeForbidden, "account may not use the API")
		return
	}
	if ctx.Data["AuthedMethod"] == (&auth_service.Session{}).Name() {
		if err := crossOriginProtection.Check(ctx.Req); err != nil {
			writeError(ctx, http.StatusForbidden, codeForbidden, "cross-origin request refused")
			return
		}
	}
	if refuseRestrictedToken(ctx, ar.Doer) {
		return
	}
	ctx.Doer = ar.Doer
	ctx.IsSigned = true
}

func writeError(ctx *context.APIContext, status int, code, msg string) {
	ctx.JSON(status, map[string]any{"errors": []any{map[string]any{"message": msg, "extensions": map[string]any{"code": code}}}})
}

type callerKey struct{}

// caller is the signed-in doer and the token scope, if a token signed them in.
type caller struct {
	doer     *user_model.User
	scope    auth_model.AccessTokenScope
	hasScope bool
	data     map[string]any // the request data (credential), for the SSO check (BR-IAM-03-008)
	listCost atomic.Int64   // cost of the list fields of this request // slithub: BR-CR-09-008
}

var (
	schemaMu                sync.Mutex
	schema                  *gqlgo.Schema
	schemaDepth, schemaCost int64
)

func buildSchema(depth, cost int64) (*gqlgo.Schema, error) {
	return gqlgo.ParseSchema(sdl, &rootResolver{}, gqlgo.UseStringDescriptions(), gqlgo.MaxDepth(int(depth)), gqlgo.MaxSelections(int(cost)))
}

// currentSchema returns the parsed schema for the current registry limits (D5).
// shortcut: one cached schema, rebuilt on change; one node.
func currentSchema() (*gqlgo.Schema, error) {
	instance := registry.Scope{Kind: registry.ScopeInstance}
	depth := registry.Int(registry.KeyGraphqlMaxDepth, instance)
	cost := registry.Int(registry.KeyGraphqlMaxCost, instance)
	schemaMu.Lock()
	defer schemaMu.Unlock()
	if schema == nil || depth != schemaDepth || cost != schemaCost {
		s, err := buildSchema(depth, cost)
		if err != nil {
			return nil, err
		}
		schema, schemaDepth, schemaCost = s, depth, cost
	}
	return schema, nil
}

// readBody reads the request body up to graphql.max_body_bytes, read on every request (X-07).
func readBody(ctx *context.APIContext) ([]byte, error) {
	limit := registry.Int(registry.KeyGraphqlMaxBodyBytes, registry.Scope{Kind: registry.ScopeInstance})
	return io.ReadAll(http.MaxBytesReader(ctx.Resp, ctx.Req.Body, limit))
}

// Serve runs one GraphQL document.
func Serve(ctx *context.APIContext) {
	var req struct {
		Query         string         `json:"query"`
		OperationName string         `json:"operationName"`
		Variables     map[string]any `json:"variables"`
	}
	body, err := readBody(ctx)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(ctx, http.StatusRequestEntityTooLarge, codeUnprocessable,
			fmt.Sprintf("body: rule %s: body is larger than %d bytes", registry.KeyGraphqlMaxBodyBytes, tooLarge.Limit))
		return
	}
	if err == nil {
		err = json.Unmarshal(body, &req)
	}
	if err != nil {
		writeError(ctx, http.StatusBadRequest, codeUnprocessable, "body: rule format: body must be a JSON object")
		return
	}
	if strings.TrimSpace(req.Query) == "" {
		writeError(ctx, http.StatusBadRequest, codeUnprocessable, "body: rule format: query must not be empty")
		return
	}
	s, err := currentSchema()
	if err != nil {
		log.Error("graphql schema: %v", err)
		writeError(ctx, http.StatusInternalServerError, codeInternal, "internal error")
		return
	}
	c := &caller{doer: ctx.Doer, data: ctx.Data}
	c.scope, c.hasScope = ctx.Data["ApiTokenScope"].(auth_model.AccessTokenScope)
	ctx.JSON(http.StatusOK, s.Exec(stdctx.WithValue(ctx, callerKey{}, c), req.Query, req.OperationName, req.Variables))
}
