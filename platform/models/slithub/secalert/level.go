// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package secalert

import (
	"context"

	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
)

// Level is how much of a repository's alerts a viewer sees (contract S37 section 2, Reading 003 roles).
type Level int

const (
	LevelNone   Level = iota // no alerts
	LevelOwn                 // detected alerts of the viewer's own pushes (Write, Maintain)
	LevelManage              // every alert, and changes (Admin, Security Manager)
)

// ViewLevel is the alert level of doer on repo with permission p; the auditor class is LevelNone first.
func ViewLevel(ctx context.Context, repo *repo_model.Repository, doer *user_model.User, p access_model.Permission) (Level, error) {
	if doer == nil || doer.ID <= 0 || slithub_role_model.IsAuditor(ctx, doer) {
		return LevelNone, nil
	}
	if p.IsAdmin() {
		return LevelManage, nil
	}
	ok, err := slithub_role_model.HasRepoPermission(ctx, repo, doer, slithub_role_model.PermManageSecurity)
	if err != nil {
		return LevelNone, err
	}
	if ok {
		return LevelManage, nil
	}
	if p.CanWrite(unit.TypeCode) {
		return LevelOwn, nil
	}
	return LevelNone, nil
}
