// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package apps

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	user_model "gitea.dev/models/user"
)

// TokenInstallationID returns the installation of an access token, or zero if absent.
func TokenInstallationID(ctx context.Context, tokenID int64) (int64, error) {
	var token Token
	found, err := db.GetEngine(ctx).ID(tokenID).Get(&token)
	if err != nil || !found {
		return 0, err
	}
	return token.InstallationID, nil
}

// InstallationSize counts the chosen repositories and the users of the account.
func InstallationSize(ctx context.Context, inst *Installation) (repos, users int64, err error) {
	repos, err = db.GetEngine(ctx).Where("installation_id = ?", inst.ID).Count(new(InstallationRepo))
	if err != nil {
		return 0, 0, err
	}
	switch inst.Target {
	case TargetOrganization:
		users, err = db.GetEngine(ctx).
			Join("INNER", "`user`", "org_user.uid = `user`.id").
			Where("org_user.org_id = ? AND `user`.type = ?", inst.AccountID, user_model.UserTypeIndividual).
			Count(new(organization.OrgUser))
	case TargetInstance:
		users, err = db.GetEngine(ctx).
			Where("type = ? AND is_active = ?", user_model.UserTypeIndividual, true).
			Count(new(user_model.User))
	case TargetUser:
		users = 1
	}
	return repos, users, err
}
