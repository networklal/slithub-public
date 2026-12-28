// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package mail is slithub's mail service (C1 4.3); this slice builds the credential change only (S8 D4).
package mail

import (
	"context"
	"os"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/mailcred"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

var ActionMailCredentialsSet = audit_model.Define("mail_credentials_set", "Changed the encrypted mail credentials.")

// SetCredentials writes the encrypted mail credentials and records mail_credentials_set with booleans only.
// Only a site administrator or the CLI user may call it. The file is written to <path>.new first and renamed into
// place after the commit; a transaction error removes it (X4-20).
func SetCredentials(ctx context.Context, doer *user_model.User, user, passwd string) error {
	if doer == nil || !(doer.IsAdmin || doer.ID == user_model.CliUserID) {
		return util.ErrPermissionDenied
	}
	path := mailcred.Path(setting.CustomConf)
	oldUser, oldPasswd, _ := mailcred.Read(path, setting.SecretKey)
	next := path + ".new"
	if err := mailcred.WriteFile(next, user, passwd); err != nil {
		return err
	}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTx(ctx, doer, ActionMailCredentialsSet, audit.ScopeSystem(),
			map[string]any{"user_set": oldUser != "", "passwd_set": oldPasswd != ""},
			map[string]any{"user_set": user != "", "passwd_set": passwd != ""})
	})
	if err != nil {
		_ = os.Remove(next)
		return err
	}
	// shortcut: same-directory rename after the commit, failure not expected; the event stays (X4-20)
	return os.Rename(next, path)
}
