// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package readonly keeps auditor reads read-only (contract S27 D3, BR-IAM-04-026). It records nothing, so
// services/context can import it.
package readonly

import (
	"context"
	"net/http"

	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
)

// ReadOnlyByClass reports whether doer reads repo only through the auditor class (D3): the permission without
// the class has no unit access and no public access. An error answers true.
func ReadOnlyByClass(ctx context.Context, repo *repo_model.Repository, doer *user_model.User) bool {
	if repo == nil || !slithub_userclass_model.AuditorMayRead(ctx, doer) {
		return false
	}
	base, err := access_model.GetIndividualUserRepoPermission(slithub_userclass_model.WithoutAuditorRead(ctx), repo, doer)
	if err != nil {
		log.Error("userclass: permission of user %d on repository %d without the class: %v", doer.ID, repo.ID, err)
		return true
	}
	return !base.HasAnyUnitAccessOrPublicAccess()
}

// RefuseClassWrite answers true for a state-changing request (method other than GET, HEAD, OPTIONS) on a
// repository that doer reads only through the auditor class.
func RefuseClassWrite(ctx context.Context, repo *repo_model.Repository, doer *user_model.User, method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return ReadOnlyByClass(ctx, repo, doer)
}
