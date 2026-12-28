// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"context"

	"gitea.dev/models/organization"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
)

// LastOwnerMessage is the REST refusal of a removal that would leave no human owner (BR-ORG-01-024, R6).
const LastOwnerMessage = "owner: rule last_human_owner: an organisation keeps at least one human owner; add another human owner first"

// HumanOwnerLeft reports whether a human owner stays when leaver leaves the Owners team of orgID: true when the leaver
// is a bot, another member of that Owners team is not a bot, or an ancestor's Owners team has a member that is not a
// bot (BR-ORG-01-024 Rule 1). Owners through slithub roles outside the Owners team are not counted.
func HumanOwnerLeft(ctx context.Context, orgID int64, leaver *user_model.User) (bool, error) {
	if leaver.IsTypeBot() {
		return true, nil
	}
	for _, id := range append([]int64{orgID}, grouptree.Ancestors(orgID)...) {
		t, err := organization.GetOwnerTeam(ctx, id)
		if organization.IsErrTeamNotExist(err) {
			continue
		} else if err != nil {
			return false, err
		}
		if err := t.LoadMembers(ctx); err != nil {
			return false, err
		}
		for _, m := range t.Members {
			if m.ID != leaver.ID && !m.IsTypeBot() {
				return true, nil
			}
		}
	}
	return false, nil
}
