// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"

	"gitea.dev/modules/json"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_setting "gitea.dev/services/slithub/setting"
)

var (
	valueFields    = []string{"value"}
	documentFields = []string{"version", "exported_at", "settings"}
	itemFields     = []string{"scope", "org", "repo", "key", "value", "locked"}
)

func formatError(ctx *context.APIContext, err error) bool {
	ctx.APIError(http.StatusUnprocessableEntity, "body: rule format: "+err.Error())
	return false
}

// decodeStrict decodes the body into out and refuses unknown fields; every failure answers 422 rule format.
func decodeStrict(ctx *context.APIContext, out any, allowed []string, itemsField string, itemAllowed []string) bool {
	data, err := io.ReadAll(ctx.Req.Body)
	if err != nil {
		return formatError(ctx, err)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return formatError(ctx, err)
	}
	var top map[string]any
	if err := json.Unmarshal(data, &top); err != nil {
		return formatError(ctx, err)
	}
	for k := range top {
		if !slices.Contains(allowed, k) {
			return formatError(ctx, fmt.Errorf("unknown field %q", k))
		}
	}
	if itemsField == "" || top[itemsField] == nil {
		return true
	}
	items, ok := top[itemsField].([]any)
	if !ok {
		return formatError(ctx, fmt.Errorf("%s must be an array", itemsField))
	}
	for i, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			return formatError(ctx, fmt.Errorf("%s[%d] must be an object", itemsField, i))
		}
		for k := range m {
			if !slices.Contains(itemAllowed, k) {
				return formatError(ctx, fmt.Errorf("unknown field %s[%d].%s", itemsField, i, k))
			}
		}
	}
	return true
}

func decodeValue(ctx *context.APIContext) (any, bool) {
	var opt api.SlithubSettingValueOption
	if !decodeStrict(ctx, &opt, valueFields, "", nil) {
		return nil, false
	}
	if opt.Value == nil {
		ctx.APIError(http.StatusUnprocessableEntity, "value: rule type: value is required")
		return nil, false
	}
	return opt.Value, true
}

// parseDryRun accepts dry_run absent, "true" or "false" only (review S9).
func parseDryRun(q url.Values) (bool, error) {
	if !q.Has("dry_run") {
		return false, nil
	}
	switch q.Get("dry_run") {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, errors.New("dry_run: rule format: must be true or false")
}

// checkWrite answers 404 or 403 before the body is read, so a caller who may not see the scope never learns
// about it from a 422 (review S10).
func checkWrite(ctx *context.APIContext, s registry.Scope) bool {
	if err := slithub_setting.CheckWrite(ctx, ctx.Doer, s, ctx.PathParam("key")); err != nil {
		ctx.APIErrorAuto(err)
		return false
	}
	return true
}

func writeList(ctx *context.APIContext, list []*api.SlithubSetting, err error) {
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	opts := utils.GetListOptions(ctx)
	total := len(list)
	if ctx.FormString("limit") == "" {
		// shortcut: the registry is a bounded list declared in code, so a request without limit gets all of it
		// (the default page of 30 no longer holds every entry since X1 added three); page and limit still page it.
		opts.PageSize = max(total, 1)
	}
	start := min(max(opts.Page-1, 0)*opts.PageSize, total)
	end := min(start+opts.PageSize, total)
	ctx.SetLinkHeader(int64(total), opts.PageSize)
	ctx.SetTotalCountHeader(int64(total))
	ctx.JSON(http.StatusOK, list[start:end])
}

func writeOne(ctx *context.APIContext, s *api.SlithubSetting, err error) {
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, s)
}

func writeNoContent(ctx *context.APIContext, err error) {
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

func orgScope(ctx *context.APIContext) registry.Scope {
	return slithub_setting.ScopeOfOrg(ctx.Org.Organization.AsUser())
}

func repoScope(ctx *context.APIContext) (registry.Scope, bool) {
	s, err := slithub_setting.ScopeOfRepo(ctx, ctx.Repo.Repository)
	if err != nil {
		ctx.APIErrorInternal(err)
		return s, false
	}
	return s, true
}

// ListInstanceLimits lists every registry entry at instance scope
func ListInstanceLimits(ctx *context.APIContext) {
	// swagger:operation GET /admin/limits admin adminListLimits
	// ---
	// summary: List every registry entry with its default, stored and effective value at instance scope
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
	//     "$ref": "#/responses/SlithubSettingList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	list, err := slithub_setting.List(ctx, ctx.Doer, slithub_setting.ScopeInstance(), nil)
	writeList(ctx, list, err)
}

// GetInstanceLimit reads one registry entry at instance scope
func GetInstanceLimit(ctx *context.APIContext) {
	// swagger:operation GET /admin/limits/{key} admin adminGetLimit
	// ---
	// summary: Get one registry entry at instance scope
	// produces:
	// - application/json
	// parameters:
	// - name: key
	//   in: path
	//   description: entry name, <area>.<name>
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSetting"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	s, err := slithub_setting.Get(ctx, ctx.Doer, ctx.PathParam("key"))
	writeOne(ctx, s, err)
}

// refuseBackupKey answers 422 for an entry of unit backup: the backup service is its one writer (D-166, X16f 4.8).
func refuseBackupKey(ctx *context.APIContext, key string) bool {
	if e, ok := registry.Lookup(key); ok && e.Unit == registry.UnitBackup {
		ctx.APIError(http.StatusUnprocessableEntity, "key: rule unit: "+key+" is a backup setting; change it through PUT /api/v1/admin/backup/settings")
		return true
	}
	return false
}

// SetInstanceLimit stores a registry value at instance scope
func SetInstanceLimit(ctx *context.APIContext) {
	// swagger:operation PUT /admin/limits/{key} admin adminSetLimit
	// ---
	// summary: Set a registry value at instance scope
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: key
	//   in: path
	//   description: entry name, <area>.<name>
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubSettingValueOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSetting"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	if refuseBackupKey(ctx, ctx.PathParam("key")) {
		return
	}
	v, ok := decodeValue(ctx)
	if !ok {
		return
	}
	s, err := slithub_setting.Set(ctx, ctx.Doer, slithub_setting.ScopeInstance(), ctx.PathParam("key"), v)
	writeOne(ctx, s, err)
}

// UnsetInstanceLimit removes a registry value at instance scope
func UnsetInstanceLimit(ctx *context.APIContext) {
	// swagger:operation DELETE /admin/limits/{key} admin adminUnsetLimit
	// ---
	// summary: Remove a registry value at instance scope
	// parameters:
	// - name: key
	//   in: path
	//   description: entry name, <area>.<name>
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	if refuseBackupKey(ctx, ctx.PathParam("key")) {
		return
	}
	writeNoContent(ctx, slithub_setting.Unset(ctx, ctx.Doer, slithub_setting.ScopeInstance(), ctx.PathParam("key")))
}

// LockInstanceLimit locks a registry entry at instance scope
func LockInstanceLimit(ctx *context.APIContext) {
	// swagger:operation PUT /admin/limits/{key}/lock admin adminLockLimit
	// ---
	// summary: Lock a registry entry at instance scope
	// produces:
	// - application/json
	// parameters:
	// - name: key
	//   in: path
	//   description: entry name, <area>.<name>
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSetting"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	if refuseBackupKey(ctx, ctx.PathParam("key")) {
		return
	}
	s, err := slithub_setting.Lock(ctx, ctx.Doer, slithub_setting.ScopeInstance(), ctx.PathParam("key"))
	writeOne(ctx, s, err)
}

// UnlockInstanceLimit unlocks a registry entry at instance scope
func UnlockInstanceLimit(ctx *context.APIContext) {
	// swagger:operation DELETE /admin/limits/{key}/lock admin adminUnlockLimit
	// ---
	// summary: Unlock a registry entry at instance scope
	// produces:
	// - application/json
	// parameters:
	// - name: key
	//   in: path
	//   description: entry name, <area>.<name>
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSetting"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	if refuseBackupKey(ctx, ctx.PathParam("key")) {
		return
	}
	s, err := slithub_setting.Unlock(ctx, ctx.Doer, slithub_setting.ScopeInstance(), ctx.PathParam("key"))
	writeOne(ctx, s, err)
}

// ExportLimits exports every stored registry value
func ExportLimits(ctx *context.APIContext) {
	// swagger:operation GET /admin/limits/export admin adminExportLimits
	// ---
	// summary: Export every stored registry value as one document
	// produces:
	// - application/json
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSettingsDocument"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	doc, err := slithub_setting.Export(ctx, ctx.Doer)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, doc)
}

// ApplyLimits replaces the stored registry values with a document
func ApplyLimits(ctx *context.APIContext) {
	// swagger:operation POST /admin/limits/apply admin adminApplyLimits
	// ---
	// summary: Make the stored registry values equal a document; rows missing from it are removed
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: dry_run
	//   in: query
	//   description: list the changes without writing them
	//   type: boolean
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubSettingsDocument"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSettingsApplyResult"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "422":
	//     "$ref": "#/responses/validationError"
	dryRun, err := parseDryRun(ctx.Req.URL.Query())
	if err != nil {
		ctx.APIError(http.StatusUnprocessableEntity, err.Error())
		return
	}
	var doc api.SlithubSettingsDocument
	if !decodeStrict(ctx, &doc, documentFields, "settings", itemFields) {
		return
	}
	res, err := slithub_setting.Apply(ctx, ctx.Doer, &doc, dryRun)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, res)
}

// ListOrgLimits lists every registry entry at organisation scope
func ListOrgLimits(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/limits organization orgListLimits
	// ---
	// summary: List every registry entry resolved at organisation scope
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
	//     "$ref": "#/responses/SlithubSettingList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	list, err := slithub_setting.List(ctx, ctx.Doer, orgScope(ctx), nil)
	writeList(ctx, list, err)
}

// SetOrgLimit stores a registry value at organisation scope
func SetOrgLimit(ctx *context.APIContext) {
	// swagger:operation PUT /orgs/{org}/limits/{key} organization orgSetLimit
	// ---
	// summary: Set a registry value at organisation scope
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
	// - name: key
	//   in: path
	//   description: entry name, <area>.<name>
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubSettingValueOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSetting"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	if !checkWrite(ctx, orgScope(ctx)) {
		return
	}
	v, ok := decodeValue(ctx)
	if !ok {
		return
	}
	s, err := slithub_setting.Set(ctx, ctx.Doer, orgScope(ctx), ctx.PathParam("key"), v)
	writeOne(ctx, s, err)
}

// UnsetOrgLimit removes a registry value at organisation scope
func UnsetOrgLimit(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/limits/{key} organization orgUnsetLimit
	// ---
	// summary: Remove a registry value at organisation scope
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: key
	//   in: path
	//   description: entry name, <area>.<name>
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	writeNoContent(ctx, slithub_setting.Unset(ctx, ctx.Doer, orgScope(ctx), ctx.PathParam("key")))
}

// LockOrgLimit locks a registry entry at organisation scope
func LockOrgLimit(ctx *context.APIContext) {
	// swagger:operation PUT /orgs/{org}/limits/{key}/lock organization orgLockLimit
	// ---
	// summary: Lock a registry entry at organisation scope
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: key
	//   in: path
	//   description: entry name, <area>.<name>
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSetting"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	s, err := slithub_setting.Lock(ctx, ctx.Doer, orgScope(ctx), ctx.PathParam("key"))
	writeOne(ctx, s, err)
}

// UnlockOrgLimit unlocks a registry entry at organisation scope
func UnlockOrgLimit(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/limits/{key}/lock organization orgUnlockLimit
	// ---
	// summary: Unlock a registry entry at organisation scope
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: key
	//   in: path
	//   description: entry name, <area>.<name>
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSetting"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	s, err := slithub_setting.Unlock(ctx, ctx.Doer, orgScope(ctx), ctx.PathParam("key"))
	writeOne(ctx, s, err)
}

// ListRepoLimits lists the effective registry values of a repository
func ListRepoLimits(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/limits repository repoListLimits
	// ---
	// summary: List every registry entry resolved at repository scope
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
	//     "$ref": "#/responses/SlithubSettingList"
	//   "404":
	//     "$ref": "#/responses/notFound"
	list, err := slithub_setting.List(ctx, ctx.Doer, registry.Scope{}, ctx.Repo.Repository)
	writeList(ctx, list, err)
}

// SetRepoLimit stores a registry value at repository scope
func SetRepoLimit(ctx *context.APIContext) {
	// swagger:operation PUT /repos/{owner}/{repo}/limits/{key} repository repoSetLimit
	// ---
	// summary: Set a registry value at repository scope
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
	// - name: key
	//   in: path
	//   description: entry name, <area>.<name>
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubSettingValueOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSetting"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	s, ok := repoScope(ctx)
	if !ok || !checkWrite(ctx, s) {
		return
	}
	v, ok := decodeValue(ctx)
	if !ok {
		return
	}
	res, err := slithub_setting.Set(ctx, ctx.Doer, s, ctx.PathParam("key"), v)
	writeOne(ctx, res, err)
}

// UnsetRepoLimit removes a registry value at repository scope
func UnsetRepoLimit(ctx *context.APIContext) {
	// swagger:operation DELETE /repos/{owner}/{repo}/limits/{key} repository repoUnsetLimit
	// ---
	// summary: Remove a registry value at repository scope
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
	// - name: key
	//   in: path
	//   description: entry name, <area>.<name>
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	s, ok := repoScope(ctx)
	if !ok {
		return
	}
	writeNoContent(ctx, slithub_setting.Unset(ctx, ctx.Doer, s, ctx.PathParam("key")))
}
