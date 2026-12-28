// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package team

import (
	"context"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"

	"xorm.io/builder"
)

// SoleOwnerTeams lists the Owners teams that uid is a member of and that hold no other member (BR-ORG-02-004 #2).
func SoleOwnerTeams(ctx context.Context, uid int64) ([]*organization.Team, error) {
	single := builder.Select("team_id").From("team_user").GroupBy("team_id").Having("COUNT(*) = 1")
	teams := make([]*organization.Team, 0)
	err := db.GetEngine(ctx).Table("team").
		Join("INNER", "team_user", "team_user.team_id = team.id").
		Where(builder.Eq{"team_user.uid": uid, "team.lower_name": strings.ToLower(organization.OwnerTeamName)}).
		And(builder.In("team.id", single)).
		Select("team.*").
		Find(&teams)
	return teams, err
}
