// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	backup_model "gitea.dev/models/slithub/backup"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_backup "gitea.dev/services/slithub/backup"
)

func backupError(ctx *context.APIContext, err error) {
	if e, ok := slithub_backup.AsError(err); ok && e.Status != 0 {
		ctx.APIError(e.Status, e.Error())
		return
	}
	ctx.APIErrorInternal(err)
}

func backupSettings() *api.SlithubBackupSettings {
	s := slithub_backup.Get()
	return &api.SlithubBackupSettings{VolumePath: s.VolumePath, EffectiveVolumePath: s.EffectiveVolumePath, Schedule: s.Schedule, KeepTime: s.KeepTime}
}

// GetBackupSettings returns the built-in backup settings
func GetBackupSettings(ctx *context.APIContext) {
	// swagger:operation GET /admin/backup/settings admin adminGetBackupSettings
	// ---
	// summary: Get the built-in backup settings (stored values and the effective volume)
	// produces:
	// - application/json
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubBackupSettings"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	ctx.JSON(http.StatusOK, backupSettings())
}

// SetBackupSettings changes the built-in backup settings
func SetBackupSettings(ctx *context.APIContext) {
	// swagger:operation PUT /admin/backup/settings admin adminSetBackupSettings
	// ---
	// summary: Change the built-in backup settings; an absent field stays, "" unsets the key so its default applies
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubBackupSettingsOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubBackupSettings"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubBackupSettingsOption](ctx)
	if err := slithub_backup.SetConfig(ctx, ctx.Doer, slithub_backup.Input{VolumePath: form.VolumePath, Schedule: form.Schedule, KeepTime: form.KeepTime}); err != nil {
		backupError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, backupSettings())
}

// ListBackupRuns lists the backup runs
func ListBackupRuns(ctx *context.APIContext) {
	// swagger:operation GET /admin/backup/runs admin adminListBackupRuns
	// ---
	// summary: List the backup runs, newest first, including skipped and failed ones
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
	//     "$ref": "#/responses/SlithubBackupRunList"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	opts := utils.GetListOptions(ctx)
	list, err := backup_model.List(ctx, opts.Page, opts.PageSize)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	total, err := backup_model.Count(ctx)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	res := make([]*api.SlithubBackupRun, len(list))
	for i, r := range list {
		res[i] = slithub_backup.ToAPI(r)
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, res)
}

// StartBackupRun starts a backup
func StartBackupRun(ctx *context.APIContext) {
	// swagger:operation POST /admin/backup/runs admin adminStartBackupRun
	// ---
	// summary: Start a backup now; a start while another backup runs is recorded as skipped and answers 409
	// produces:
	// - application/json
	// responses:
	//   "202":
	//     "$ref": "#/responses/SlithubBackupRun"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "409":
	//     "$ref": "#/responses/conflict"
	r, err := slithub_backup.Start(ctx, ctx.Doer, backup_model.TriggerAPI)
	if err != nil {
		backupError(ctx, err)
		return
	}
	ctx.JSON(http.StatusAccepted, slithub_backup.ToAPI(r))
}
