// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package diffview holds the per-user "one file at a time" choice of the diff views (BR-CR-02-005).
package diffview

import (
	"context"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
)

// SettingKey is the user setting that keeps the choice (two segments, R7).
const SettingKey = "slithub.diff_file_by_file"

// Enabled reports whether the diff shows one file at a time. A form value of "true" or "false" is the doer's new
// choice and is written for a signed-in doer, as the whitespace behaviour is; an empty form reads the saved choice.
// An anonymous reader gets the form value for the request only.
func Enabled(ctx context.Context, doer *user_model.User, form string) bool {
	if doer == nil {
		return form == "true"
	}
	if form == "true" || form == "false" {
		if err := user_model.SetUserSetting(ctx, doer.ID, SettingKey, form); err != nil {
			log.Error("SetUserSetting: %v", err)
		}
		return form == "true"
	}
	v, err := user_model.GetUserSetting(ctx, doer.ID, SettingKey, "false")
	return err == nil && v == "true"
}

// MaxFiles returns the file limit of one diff request: one file in one-file mode, unless the request loads files on
// demand (file-only), else the upstream limit.
func MaxFiles(on, fileOnly bool, maxFiles int) int {
	if on && !fileOnly {
		return 1
	}
	return maxFiles
}
