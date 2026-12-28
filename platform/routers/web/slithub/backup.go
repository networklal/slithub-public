// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"time"

	backup_model "gitea.dev/models/slithub/backup"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	slithub_backup "gitea.dev/services/slithub/backup"
)

const tplBackup templates.TplName = "slithub/admin/backup"

// Widths of the settings form (A-50, X16f 4.2); the registry value column has no width of its own. The binding tags
// below repeat them as literals (a tag cannot name a constant); TestBackupFormWidths ties both together.
const (
	backupVolumeWidth   = 1024 // path width
	backupScheduleWidth = 255  // cron width
	backupKeepWidth     = 64   // keep-time width
)

// BackupSettingsForm is the settings form of /-/admin/backup (contract S38 4.1).
type BackupSettingsForm struct {
	middleware.FormDefaultValidator
	VolumePath string `binding:"MaxSize(1024)"`
	Schedule   string `binding:"MaxSize(255)"`
	KeepTime   string `binding:"MaxSize(64)"`
}

// backupRow is one history row of 4.3.
type backupRow struct {
	Started, Trigger, Status, Size, Snapshot, Error string
	Removed                                         bool
}

// AdminBackup shows the settings, the history and the snapshot layout (GET /-/admin/backup).
func AdminBackup(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("slithub.backup.title")
	ctx.Data["PageIsAdminSlithubBackup"] = true
	ctx.Data["BackupWidths"] = map[string]int{"Volume": backupVolumeWidth, "Schedule": backupScheduleWidth, "Keep": backupKeepWidth}
	s := slithub_backup.Get()
	ctx.Data["VolumeValue"] = s.VolumePath
	if s.VolumePath == "" {
		ctx.Data["VolumeValue"] = s.EffectiveVolumePath
	}
	ctx.Data["Backup"] = s
	remote, err := slithub_backup.Remote() // BR-ADMIN-06-008
	ctx.Data["Remote"] = remote
	if err != nil {
		ctx.Data["RemoteError"] = err.Error()
	}
	page := max(ctx.FormInt("page"), 1)
	size := setting.UI.Admin.NoticePagingNum
	list, err := backup_model.List(ctx, page, size)
	if err != nil {
		ctx.ServerError("backup list", err)
		return
	}
	total, err := backup_model.Count(ctx)
	if err != nil {
		ctx.ServerError("backup count", err)
		return
	}
	rows := make([]backupRow, len(list))
	for i, r := range list {
		rows[i] = backupRow{
			Started: time.Unix(r.StartedUnix, 0).UTC().Format("2006-01-02 15:04:05 UTC"), Trigger: r.Trigger, Status: r.Status,
			Snapshot: r.Snapshot, Error: r.Error, Removed: r.RemovedUnix != 0,
		}
		if r.Status == backup_model.StatusSuccess {
			rows[i].Size = util.FormatByteSize(r.Size)
		}
	}
	ctx.Data["Runs"] = rows
	ctx.Data["Layout"] = slithub_backup.Layout
	ctx.Data["Page"] = context.NewPagerBuilder(ctx).TotalCount(total).PerPageLimit(size).CurPage(page).Build()
	ctx.HTML(http.StatusOK, tplBackup)
}

func flashBackupError(ctx *context.Context, err error) bool {
	if err == nil {
		return false
	}
	if e, ok := slithub_backup.AsError(err); ok {
		ctx.Flash.Error(e.Error())
		return false
	}
	ctx.ServerError("slithub backup", err)
	return true
}

// AdminBackupPost saves the settings (POST /-/admin/backup).
func AdminBackupPost(ctx *context.Context) {
	form := web.GetForm[*BackupSettingsForm](ctx)
	err := slithub_backup.SetConfig(ctx, ctx.Doer, slithub_backup.Input{VolumePath: &form.VolumePath, Schedule: &form.Schedule, KeepTime: &form.KeepTime})
	if flashBackupError(ctx, err) {
		return
	}
	if err == nil {
		ctx.Flash.Success(ctx.Tr("slithub.backup.saved"))
	}
	ctx.Redirect(setting.AppSubURL + "/-/admin/backup")
}

// AdminBackupRun starts a backup (POST /-/admin/backup/run).
func AdminBackupRun(ctx *context.Context) {
	_, err := slithub_backup.Start(ctx, ctx.Doer, backup_model.TriggerConsole)
	switch {
	case slithub_backup.IsSkipped(err):
		ctx.Flash.Warning(ctx.Tr("slithub.backup.run_skipped"))
	case flashBackupError(ctx, err):
		return
	case err == nil:
		ctx.Flash.Success(ctx.Tr("slithub.backup.run_started"))
	}
	ctx.Redirect(setting.AppSubURL + "/-/admin/backup")
}
