// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package access // slithub: BR-GOV-02-008

import (
	"context" // slithub: BR-REPO-03-004

	perm_model "gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"   // slithub: BR-REPO-03-004
	"gitea.dev/models/slithub/grouprole" // slithub: BR-GOV-02-008
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user" // slithub: BR-REPO-03-004
)

// SlithubIntersect is the permission whose AccessMode and every UnitAccessMode are the lower of a and b (contract
// S40 hook 12: a service account acting for a member never has more than either of them). Wiring only: the
// unexported fields of Permission force this package (A-47).
func SlithubIntersect(a, b *Permission) Permission {
	p := Permission{AccessMode: min(a.AccessMode, b.AccessMode), units: a.units, unitsMode: map[unit.Type]perm_model.AccessMode{}}
	for _, u := range a.units {
		p.unitsMode[u.Type] = min(a.UnitAccessMode(u.Type), b.UnitAccessMode(u.Type))
	}
	return p
}

// SlithubDelegated is perm, the right of user on repo, lowered to what the service account that acts for user also // slithub: BR-GOV-02-008
// has (grouprole.Acting): a service below the router only sees the member as doer. // slithub: BR-GOV-02-008
func SlithubDelegated(ctx context.Context, repo *repo_model.Repository, user *user_model.User, perm Permission) (Permission, error) { // slithub: BR-GOV-02-008
	if user == nil { // slithub: BR-GOV-02-008
		return perm, nil // slithub: BR-GOV-02-008
	} // slithub: BR-GOV-02-008
	sa, err := grouprole.Acting(ctx, repo.OwnerID, user.ID) // slithub: BR-GOV-02-008
	if err != nil {                                         // slithub: BR-GOV-02-008
		return Permission{}, err // slithub: BR-GOV-02-008
	} // slithub: BR-GOV-02-008
	if sa == nil { // slithub: BR-GOV-02-008
		return perm, nil // slithub: BR-GOV-02-008
	} // slithub: BR-GOV-02-008
	saPerm, err := GetIndividualUserRepoPermission(ctx, repo, sa) // slithub: BR-REPO-03-004
	if err != nil {                                               // slithub: BR-REPO-03-004
		return Permission{}, err // slithub: BR-REPO-03-004
	} // slithub: BR-REPO-03-004
	return SlithubIntersect(&perm, &saPerm), nil // slithub: BR-REPO-03-004
} // slithub: BR-REPO-03-004
