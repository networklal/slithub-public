// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package obs

import (
	"net/url"
	"time"

	admin_model "gitea.dev/models/admin"
	user_model "gitea.dev/models/user"
	webhook_model "gitea.dev/models/webhook"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/logfmt"
	"gitea.dev/modules/structs"
)

// JobLine writes one slithub_jobs line per cron task run (hook 7).
func JobLine(task, status string, start time.Time) {
	logfmt.Write("slithub_jobs", log.INFO, logfmt.Fields{"task": task, "status": status, "duration_ms": time.Since(start).Milliseconds()})
}

// WebhookLine writes one slithub_webhooks line per delivery attempt (hook 8); the host only, never the URL.
func WebhookLine(w *webhook_model.Webhook, t *webhook_model.HookTask) {
	host := "-"
	if u, err := url.Parse(w.URL); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	code := 0
	if t.ResponseInfo != nil {
		code = t.ResponseInfo.Status
	}
	// shortcut: upstream keeps no delivery start, so the duration runs from the delivered stamp set in the deferred update.
	ms := time.Since(time.Unix(0, int64(t.Delivered))).Milliseconds()
	logfmt.Write("slithub_webhooks", log.INFO, logfmt.Fields{
		"hook_id": w.ID, "type": string(w.Type), "task_uuid": t.UUID, "event": string(t.EventType), "host": host, "success": t.IsSucceed, "status_code": code, "duration_ms": ms,
	}) // slithub: BR-ADMIN-08-001
}

var taskStatus = map[structs.TaskStatus]string{
	structs.TaskStatusQueued: "queued", structs.TaskStatusRunning: "running", structs.TaskStatusStopped: "cancelled",
	structs.TaskStatusFailed: "error", structs.TaskStatusFinished: "finished",
}

// ImportLine writes one slithub_importexport line when a migration task ends (hook 9).
func ImportLine(t *admin_model.Task) {
	logfmt.Write("slithub_importexport", log.INFO, logfmt.Fields{"kind": "migration", "id": t.ID, "status": taskStatus[t.Status], "actor_id": t.DoerID})
}

// ImportLineAuditExport writes one slithub_importexport line per admin audit export (hook 13).
func ImportLineAuditExport(doer *user_model.User) {
	var id int64
	if doer != nil {
		id = doer.ID
	}
	logfmt.Write("slithub_importexport", log.INFO, logfmt.Fields{"kind": "audit_export", "id": 0, "status": "finished", "actor_id": id})
}

func bundleLine(actorID, bytes int64) {
	logfmt.Write("slithub_importexport", log.INFO, logfmt.Fields{"kind": "support_bundle", "id": 0, "status": "finished", "actor_id": actorID, "bytes": bytes})
}
