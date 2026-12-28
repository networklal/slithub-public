// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package emailprivacy is the optional push block of a user whose email address is hidden: a push that carries one of
// the account's addresses in a new commit is refused (BR-COLLAB-05-012, contract W18-COLLAB0105 D6 and D8).
package emailprivacy

import (
	"context"

	user_model "gitea.dev/models/user"
)

// SettingKey is the user_setting key of the switch; a missing row means off.
const SettingKey = "slithub.private_email_push_block"

// PushBlock reports whether the user switched the push block on. Only the stored value "true" means on.
func PushBlock(ctx context.Context, uid int64) (bool, error) {
	v, err := user_model.GetUserSetting(ctx, uid, SettingKey, "false")
	return err == nil && v == "true", err
}

// SetPushBlock stores the switch; it writes only when the value differs from the stored one.
func SetPushBlock(ctx context.Context, uid int64, on bool) error {
	cur, err := PushBlock(ctx, uid)
	if err != nil || cur == on {
		return err
	}
	v := "false"
	if on {
		v = "true"
	}
	return user_model.SetUserSetting(ctx, uid, SettingKey, v)
}
