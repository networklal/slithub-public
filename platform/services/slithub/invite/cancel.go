// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package invite

import (
	"context"
	"net/http"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/slithub/grouprole"
	slithub_share "gitea.dev/models/slithub/share"
	user_model "gitea.dev/models/user"

	"xorm.io/builder"
)

// CancelAllFor removes every pending invitation of the address to the organisation's teams and repositories in one
// transaction and returns how many it removed (contract S32 section 4.8, BR-IAM-04-024 Rule 1).
func CancelAllFor(ctx context.Context, doer *user_model.User, org *organization.Organization, email string) (int, error) {
	if err := checkAuditor(ctx, doer); err != nil {
		return 0, err
	}
	if !doer.IsAdmin {
		if ok, err := grouprole.IsOwner(ctx, doer, org.ID); err != nil {
			return 0, err
		} else if !ok {
			return 0, refuse(http.StatusForbidden, "team", "owner", "only owners cancel the invitations of a person")
		}
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || user_model.ValidateEmail(email) != nil {
		return 0, refuse(http.StatusUnprocessableEntity, "email", "email", "a valid address is required")
	}
	cond := builder.Expr("LOWER(email) = ?", email).And(builder.Or(
		builder.Eq{"kind": slithub_share.KindTeam}.And(builder.In("team_id", builder.Select("id").From("team").Where(builder.Eq{"org_id": org.ID}))),
		builder.Eq{"kind": slithub_share.KindRepo}.And(builder.In("repo_id", builder.Select("id").From("repository").Where(builder.Eq{"owner_id": org.ID}))),
	))
	n := 0
	err := db.WithTx(ctx, func(ctx context.Context) error {
		rows, _, err := slithub_share.ListInvitations(ctx, cond, db.ListOptionsAll)
		if err != nil {
			return err
		}
		for _, inv := range rows {
			if err := deleteInvitationTx(ctx, doer, inv, scopeOf(Target{Org: org}), "cancel_all"); err != nil {
				return err
			}
		}
		n = len(rows)
		return nil
	})
	return n, err
}
