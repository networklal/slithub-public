// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package approval

import (
	"context"
	"net/url"

	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// SettingRow is one checkbox of the approval settings block (D11); Label is a locale key.
type SettingRow struct {
	Key, Label string
	On         bool
	LockedBy   string // scope that locks the key above the repository, else ""
	Disabled   bool
}

var settingKeys = []struct{ key, label string }{
	{registry.KeyApprovalsPreventAuthor, "slithub.approval.prevent_author"},
	{registry.KeyApprovalsKeepOnPush, "slithub.approval.keep_on_push"},
	{registry.KeyMergeThreadsResolved, "slithub.approval.threads_resolved"},
}

// SettingsView resolves the switches at the repository scope.
func SettingsView(ctx context.Context, repo *repo_model.Repository) ([]SettingRow, error) {
	s, err := slithub_setting.ScopeOfRepo(ctx, repo)
	if err != nil {
		return nil, err
	}
	rows := make([]SettingRow, 0, len(settingKeys))
	for _, k := range settingKeys {
		eff := registry.Resolve(k.key, s)
		row := SettingRow{Key: k.key, Label: k.label}
		row.On, _ = eff.Value.(bool)
		if eff.LockedAt != "" && eff.LockedAt != registry.ScopeRepo {
			row.LockedBy = string(eff.LockedAt)
		}
		row.Disabled = row.LockedBy != ""
		rows = append(rows, row)
	}
	return rows, nil
}

// SaveSettings writes the keys whose posted state differs from the effective value, in one call of the setting
// service (permission, lock and audit are its). A checkbox is on when present; a locked key that is not posted is
// skipped, as a disabled box is not submitted. changed is false when nothing was written.
func SaveSettings(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, form url.Values) (changed bool, err error) {
	s, err := slithub_setting.ScopeOfRepo(ctx, repo)
	if err != nil {
		return false, err
	}
	rows, err := SettingsView(ctx, repo)
	if err != nil {
		return false, err
	}
	values := map[string]any{}
	for _, r := range rows {
		present := form.Has(r.Key) && form.Get(r.Key) != ""
		if r.LockedBy != "" && !form.Has(r.Key) {
			continue
		}
		if present != r.On {
			values[r.Key] = present
		}
	}
	if len(values) == 0 {
		return false, nil
	}
	if err := slithub_setting.SetManyAs(ctx, doer, s, values, nil); err != nil {
		return false, err
	}
	return true, nil
}
