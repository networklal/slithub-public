// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package reviewer

import (
	"context"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
)

// repoScope is the body of services/slithub/setting.ScopeOfRepo. It is copied because that package cannot be
// imported here without an import cycle (TestRepoScope keeps the copy equal).
func repoScope(ctx context.Context, repo *repo_model.Repository) (registry.Scope, error) {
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

// CodeOwnerRequests filters the code owners to request automatically (D12, R-8, R-9, R-10). It returns empty maps
// when the switch is off, the poster may not change review requests, or a human reviewer is already set
// (a review row of a user other than the poster, or of a team); else the owners with write access.
func CodeOwnerRequests(ctx context.Context, pr *issues_model.PullRequest, poster *user_model.User, latest issues_model.ReviewList, users map[int64]*user_model.User, teams map[string]*organization.Team) (map[int64]*user_model.User, map[string]*organization.Team, error) {
	noUsers, noTeams := map[int64]*user_model.User{}, map[string]*organization.Team{}
	repo := pr.BaseRepo
	if repo == nil {
		if err := pr.LoadBaseRepo(ctx); err != nil {
			return nil, nil, err
		}
		repo = pr.BaseRepo
	}
	s, err := repoScope(ctx, repo)
	if err != nil {
		return nil, nil, err
	}
	if !registry.Bool(registry.KeyCodeownersAutoRequest, s) || !CanChangeRequests(ctx, poster, repo) {
		return noUsers, noTeams, nil
	}
	for _, r := range latest {
		if r.ReviewerTeamID > 0 || r.ReviewerID != poster.ID {
			return noUsers, noTeams, nil
		}
	}
	outUsers := map[int64]*user_model.User{}
	for id, u := range users {
		ok, err := access_model.HasAccessUnit(ctx, u, repo, unit.TypeCode, perm.AccessModeWrite)
		if err != nil {
			return nil, nil, err
		}
		if ok {
			outUsers[id] = u
		}
	}
	outTeams := map[string]*organization.Team{}
	for key, t := range teams {
		if (t.IncludesAllRepositories || organization.HasTeamRepo(ctx, t.OrgID, t.ID, repo.ID)) &&
			t.UnitAccessMode(ctx, unit.TypeCode) >= perm.AccessModeWrite {
			outTeams[key] = t
		}
	}
	return outUsers, outTeams, nil
}
