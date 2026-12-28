// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package git // slithub: BR-GOV-02-008

import (
	"context"

	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/grouprole"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/auditmeta"
)

// SlithubDelegateMay is false when the request is delegated for userID and the service account does not pass may for
// itself. The lists of a branch or tag rule are read by ID, without any permission, so each list question is asked for
// the account too. An error gives false. It is true without a query for every other request (BR-GOV-02-008, A-450).
func SlithubDelegateMay(ctx context.Context, repoID, userID int64, may func(sa *user_model.User, p access_model.Permission) bool) bool {
	if d, ok := auditmeta.DelegateOf(ctx); !ok || d.MemberID != userID {
		return true
	}
	repo, err := repo_model.GetRepositoryByID(ctx, repoID)
	if err != nil {
		log.Error("delegated rule list, repository %d: %v", repoID, err)
		return false
	}
	sa, err := grouprole.Acting(ctx, repo.OwnerID, userID)
	if err != nil {
		log.Error("delegated rule list, repository %d: %v", repoID, err)
		return false
	}
	if sa == nil {
		return true
	}
	p, err := access_model.GetIndividualUserRepoPermission(ctx, repo, sa)
	if err != nil {
		log.Error("delegated rule list, repository %d: %v", repoID, err)
		return false
	}
	return may(sa, p)
}
