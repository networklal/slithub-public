// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Audit export and audit API keys (contract S16 section 3, BR-GOV-02-016, BR-GOV-02-018).
const (
	KeyAuditExportSyncLimit    = "audit.export_sync_limit"
	KeyAuditExportKeepHours    = "audit.export_keep_hours"
	KeyAuditExportMaxQueued    = "audit.export_max_queued"
	KeyRatelimitAuditAPILimit  = "ratelimit.audit_api_limit"
	KeyRatelimitAuditAPIWindow = "ratelimit.audit_api_window"
)

func init() {
	register(
		instanceLimit(KeyAuditExportSyncLimit, "events", "Events an audit export may hold to be answered at once; a larger export runs in the background and mails the requester (BR-GOV-02-016).", 100000, 1, 10000000),
		instanceLimit(KeyAuditExportKeepHours, "hours", "Hours a background audit export file is kept for download.", 24, 1, 720),
		instanceLimit(KeyAuditExportMaxQueued, "exports", "Background audit exports one requester may have queued or running at once (D-62, BR-GOV-02-016).", 3, 1, 100),
	)
	register(window(KeyRatelimitAuditAPILimit, KeyRatelimitAuditAPIWindow, "Audit API requests per client (reference 1750 per 3600 s, BR-GOV-02-018)", 1750, 3600)...)
}
