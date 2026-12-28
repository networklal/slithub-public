// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repopolicy

import (
	"context"

	repo_model "gitea.dev/models/repo"
	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility" // slithub: BR-REPO-01-029
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"
)

// ForkPrivate reports whether a fork of base owned by forkOwner must be private, so that a fork never exposes more
// than its source (BR-CR-08-005, contract W18-CR0608 D11):
//   - a private source, or a source of a private-visibility owner: private;
//   - a fork owned by a private-visibility organisation: private (W18-REPO01b 4.2, ceiling); // slithub: BR-REPO-01-029
//   - an internal source (a non-private repository of a limited-visibility owner, RF-1, or one set to internal):
//     private, unless the fork owner is an organisation whose visibility is limited or private;
//   - a public source: not private.
func ForkPrivate(ctx context.Context, base *repo_model.Repository, forkOwner *user_model.User) (bool, error) {
	if err := base.LoadOwner(ctx); err != nil {
		return false, err
	}
	if base.IsPrivate || base.Owner.Visibility == structs.VisibleTypePrivate {
		return true, nil
	}
	if forkOwner.IsOrganization() && forkOwner.Visibility == structs.VisibleTypePrivate { // slithub: BR-REPO-01-029
		return true, nil // slithub: BR-REPO-01-029
	} // slithub: BR-REPO-01-029
	level, err := slithub_repovisibility_model.Of(ctx, base.ID, base.IsPrivate, base.Owner.Visibility) // slithub: BR-REPO-01-029
	if err != nil {                                                                                    // slithub: BR-REPO-01-029
		return false, err // slithub: BR-REPO-01-029
	} // slithub: BR-REPO-01-029
	if level == slithub_repovisibility_model.Internal { // slithub: BR-REPO-01-029
		return !(forkOwner.IsOrganization() && forkOwner.Visibility != structs.VisibleTypePublic), nil
	}
	return false, nil
}
