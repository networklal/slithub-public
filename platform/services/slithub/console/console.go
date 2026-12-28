// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package console records the site administration changes that upstream leaves unaudited (BR-ADMIN-02-003).
package console

import (
	"context"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	system_model "gitea.dev/models/system"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

var (
	ActionSystemSettingSet    = audit_model.Define("system_setting_set", "Changed instance settings in the site administration.")
	ActionSystemWebhookCreate = audit_model.Define("system_webhook_create", "Created instance-wide webhook {webhook} through the admin API.")
	ActionSystemWebhookUpdate = audit_model.Define("system_webhook_update", "Changed instance-wide webhook {webhook} through the admin API.")
	ActionSystemWebhookDelete = audit_model.Define("system_webhook_delete", "Deleted instance-wide webhook {webhook} through the admin API.")
)

// SetSystemSettings writes the instance settings and records system_setting_set with the changed keys only (D1).
func SetSystemSettings(ctx context.Context, doer *user_model.User, settings map[string]string) error {
	if doer == nil || !doer.IsAdmin {
		return util.ErrPermissionDenied
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		_, all, err := system_model.GetAllSettings(ctx)
		if err != nil {
			return err
		}
		before, after := map[string]any{}, map[string]any{}
		for k, v := range settings {
			old, ok := all[k]
			if ok && old == v {
				continue
			}
			if ok {
				before[k] = old
			} else {
				before[k] = nil
			}
			after[k] = v
		}
		if err := system_model.SetSettings(ctx, settings); err != nil {
			return err
		}
		if len(after) == 0 {
			return nil
		}
		return slithub_audit.RecordTx(ctx, doer, ActionSystemSettingSet, audit.ScopeSystem(), before, after)
	})
}

// WebhookKind names the events of an instance webhook changed through the admin API.
func WebhookKind() slithub_audit.Kind {
	return slithub_audit.Kind{Add: ActionSystemWebhookCreate, Update: ActionSystemWebhookUpdate, Remove: ActionSystemWebhookDelete}
}
