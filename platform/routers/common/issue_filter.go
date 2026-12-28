// Copyright 2025 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package common

import (
	"context"
	"slices" // slithub: BR-IAM-04-001

	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit" // slithub: BR-IAM-04-001
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/util"
)

func ParseIssueFilterStateIsClosed(state string) optional.Option[bool] {
	switch state {
	case "all":
		return optional.None[bool]()
	case "closed":
		return optional.Some(true)
	case "", "open":
		return optional.Some(false)
	default:
		return optional.Some(false) // unknown state, undefined behavior
	}
}

func ParseIssueFilterTypeIsPull(typ string) optional.Option[bool] {
	return optional.FromMapLookup(map[string]bool{"pulls": true, "issues": false}, typ)
}

type SearchIssuesRepoIDsOptions struct {
	Doer       *user_model.User
	PublicOnly bool
	OwnerName  string
	TeamName   string
	IsPull     optional.Option[bool] // the asked kind; unset asks for both // slithub: BR-IAM-04-001
}

// SearchIssuesRepoIDs resolves the repository filter of an issue search. allPublic makes the indexer
// match everything its own is_public covers (modules/indexer/issues/util.go), so repoIDs omits those.
// // slithub: BR-IAM-04-001
// Each kind comes only from repositories where the doer reads that kind: pullRepoIDs is set when no kind was asked // slithub: BR-IAM-04-001
// and the pull requests come from other repositories than the issues (repoIDs then holds for issues only). // slithub: BR-IAM-04-001
func SearchIssuesRepoIDs(ctx context.Context, opts SearchIssuesRepoIDsOptions) (repoIDs, pullRepoIDs []int64, allPublic bool, err error) { // slithub: BR-IAM-04-001
	searchOpts := repo_model.SearchRepoOptions{
		Private:     opts.Doer != nil,
		Collaborate: optional.None[bool](),
		Actor:       opts.Doer,
	}
	searchOpts.ApplyPublicOnly(opts.PublicOnly)
	if opts.OwnerName != "" {
		owner, err := user_model.GetUserByName(ctx, opts.OwnerName)
		if err != nil {
			return nil, nil, false, err // slithub: BR-IAM-04-001
		}
		searchOpts.OwnerID = owner.ID
		searchOpts.Collaborate = optional.Some(false)
	}
	if opts.TeamName != "" {
		if opts.OwnerName == "" {
			return nil, nil, false, util.NewInvalidArgumentErrorf("owner organisation is required for filtering on team") // slithub: BR-IAM-04-001
		}
		team, err := organization.GetTeam(ctx, searchOpts.OwnerID, opts.TeamName)
		if err != nil {
			return nil, nil, false, err // slithub: BR-IAM-04-001
		}
		searchOpts.TeamID = team.ID
	}

	// SearchRepoOptions.AllPublic and AllLimited only apply under an owner filter, so the indexer covers them
	allPublic = opts.OwnerName == "" && repo_model.MayMatchAllPublicRepos(opts.Doer) // slithub: BR-IAM-04-001
	if allPublic && !searchOpts.Private {                                            // slithub: BR-IAM-04-001
		return []int64{0}, nil, allPublic, nil // sees nothing beyond is_public, so skip the query // slithub: BR-IAM-04-001
	} // slithub: BR-IAM-04-001
	find := func(unitType unit.Type) ([]int64, error) { // slithub: BR-IAM-04-001
		searchOpts.UnitType = unitType                           // slithub: BR-IAM-04-001
		cond := repo_model.SearchRepositoryCondition(searchOpts) // slithub: BR-IAM-04-001
		if allPublic {                                           // slithub: BR-IAM-04-001
			cond = cond.And(repo_model.NotPublicRepoUnderPublicOwnerCond()) // enumerating them scales with the instance // slithub: BR-IAM-04-001
		} // slithub: BR-IAM-04-001
		ids, err := repo_model.SearchRepositoryIDsByCondition(ctx, cond) // slithub: BR-IAM-04-001
		if err == nil && len(ids) == 0 {                                 // slithub: BR-IAM-04-001
			ids = []int64{0} // no repos found, don't let the indexer return all repos // slithub: BR-IAM-04-001
		} // slithub: BR-IAM-04-001
		return ids, err // slithub: BR-IAM-04-001
	} // slithub: BR-IAM-04-001
	unitType := unit.TypeIssues // slithub: BR-IAM-04-001
	if opts.IsPull.Value() {    // slithub: BR-IAM-04-001
		unitType = unit.TypePullRequests // slithub: BR-IAM-04-001
	} // slithub: BR-IAM-04-001
	if repoIDs, err = find(unitType); err != nil { // slithub: BR-IAM-04-001
		return nil, nil, false, err // slithub: BR-IAM-04-001
	} // slithub: BR-IAM-04-001
	if !opts.IsPull.Has() { // slithub: BR-IAM-04-001
		if pullRepoIDs, err = find(unit.TypePullRequests); err != nil { // slithub: BR-IAM-04-001
			return nil, nil, false, err // slithub: BR-IAM-04-001
		} // slithub: BR-IAM-04-001
		slices.Sort(repoIDs)                    // slithub: BR-IAM-04-001
		slices.Sort(pullRepoIDs)                // slithub: BR-IAM-04-001
		if slices.Equal(repoIDs, pullRepoIDs) { // slithub: BR-IAM-04-001
			pullRepoIDs = nil // slithub: BR-IAM-04-001
		} // slithub: BR-IAM-04-001
	} // slithub: BR-IAM-04-001

	return repoIDs, pullRepoIDs, allPublic, nil // slithub: BR-IAM-04-001
} // slithub: BR-IAM-04-001
