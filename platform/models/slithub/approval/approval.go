// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package approval holds the gate-level reads of the approval switches and the merge override record (contract
// W18-CR04a D3, D7). It imports no models/issues, services or routers: models/issues calls it.
package approval

import (
	"context"

	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
)

// RepoScope is the body of services/slithub/setting.ScopeOfRepo. It is copied because that package cannot be
// imported here (models never import services); TestRepoScope keeps the copy equal.
func RepoScope(ctx context.Context, repo *repo_model.Repository) (registry.Scope, error) {
	if err := repo.LoadOwner(ctx); err != nil {
		return registry.Scope{}, err
	}
	s := registry.Scope{Kind: registry.ScopeRepo, ID: repo.ID}
	if repo.Owner.IsOrganization() {
		s.OrgID = repo.OwnerID
		s.Groups = grouptree.Ancestors(repo.OwnerID)
	}
	return s, nil
}

// PreventAuthor reports whether the author of a change request may not approve it in repo. It fails closed.
func PreventAuthor(ctx context.Context, repo *repo_model.Repository) bool {
	if repo == nil {
		return true
	}
	s, err := RepoScope(ctx, repo)
	if err != nil {
		log.Error("approval.PreventAuthor: %v", err)
		return true
	}
	return registry.Bool(registry.KeyApprovalsPreventAuthor, s)
}

// DismissOnPush reports whether a push that changes the diff removes the approvals of a change request into repo
// whose target matches the rule pb (nil: no rule, the project's keep switch decides). A rule that
// dismisses stale approvals wins over the project's keep switch (RA-15). It fails closed: remove.
func DismissOnPush(ctx context.Context, repo *repo_model.Repository, pb *git_model.ProtectedBranch) bool {
	if pb != nil && pb.DismissStaleApprovals {
		return true
	}
	if repo == nil {
		return true
	}
	s, err := RepoScope(ctx, repo)
	if err != nil {
		log.Error("approval.DismissOnPush: %v", err)
		return true
	}
	return !registry.Bool(registry.KeyApprovalsKeepOnPush, s)
}
