// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package oauthapproval

import (
	"context"
	"errors"
	"net/http"

	"gitea.dev/models/organization"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility" // slithub: BR-REPO-01-029
	"gitea.dev/models/slithub/tokenscope"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
)

func init() {
	tokenscope.CanSeeRepo = func(ctx context.Context, doer *user_model.User, repoID int64) bool {
		repo, err := repo_model.GetRepositoryByID(ctx, repoID)
		if err != nil {
			return false
		}
		if err := repo.LoadOwner(ctx); err != nil {
			return false
		}
		return Visible(ctx, doer, repo.Owner, repo)
	}
}

// Visible reports whether doer can see the target of a refusal, so its 403 text may name the organisation (Reading
// R3): the owner when repo is nil, else a public repository or one where doer has unit access.
func Visible(ctx context.Context, doer, owner *user_model.User, repo *repo_model.Repository) bool {
	if repo == nil {
		return owner != nil && organization.HasOrgOrUserVisible(ctx, owner, doer)
	}
	if !repo.IsPrivate && organization.HasOrgOrUserVisible(ctx, owner, doer) { // slithub: BR-REPO-01-029
		if internal, err := slithub_repovisibility_model.Stored(ctx, repo.ID); err == nil && !internal { // slithub: BR-REPO-01-029
			return true // slithub: BR-REPO-01-029
		} // slithub: BR-REPO-01-029
	} // slithub: BR-REPO-01-029
	perm, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
	if err != nil {
		return false
	}
	return perm.HasAnyUnitAccess()
}

// PackageRefusal applies the OAuth application rule to a package request of owner (contract S42 section 4.3): 0 when
// allowed, 403 with the rule text when the owner is visible, 404 otherwise, 500 on a lookup error (fail closed).
func PackageRefusal(ctx context.Context, data map[string]any, doer, owner *user_model.User, read bool) (int, string) {
	if owner == nil {
		return 0, ""
	}
	err := tokenscope.AppRefusal(ctx, data, doer, owner, 0, read && owner.Visibility.IsPublic())
	switch {
	case err == nil:
		return 0, ""
	case errors.Is(err, tokenscope.ErrAppRestricted):
		if Visible(ctx, doer, owner, nil) {
			return http.StatusForbidden, err.Error()
		}
		return http.StatusNotFound, http.StatusText(http.StatusNotFound)
	default:
		log.Error("slithub oauth package refusal: %v", err)
		return http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError)
	}
}
