// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package dashboard holds the extra conditions of the personal dashboard (contract W18-REPO0407 D2, BR-REPO-04-001).
package dashboard

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/perm"

	"xorm.io/builder"
)

// maxLanguages is an internal robustness cap of the language list, not a BRD or operator limit (R9 exception, A-50).
const maxLanguages = 50

func accessCond(userID int64, mode builder.Cond) builder.Cond {
	return builder.In("`repository`.id", builder.Select("repo_id").From("access").Where(builder.Eq{"user_id": userID}.And(mode)))
}

func ownCond(userID int64) builder.Cond { return builder.Eq{"`repository`.owner_id": userID} }

// RoleCond selects the repositories where userID has exactly role; false for an unknown role.
func RoleCond(userID int64, role string) (builder.Cond, bool) {
	switch role {
	case "owner":
		return ownCond(userID).Or(accessCond(userID, builder.Eq{"mode": perm.AccessModeOwner})), true
	case "admin":
		return accessCond(userID, builder.Eq{"mode": perm.AccessModeAdmin}), true
	case "write":
		return accessCond(userID, builder.Eq{"mode": perm.AccessModeWrite}), true
	case "read":
		return accessCond(userID, builder.Eq{"mode": perm.AccessModeRead}), true
	}
	return nil, false
}

// AdminCond selects the repositories userID owns or administers.
func AdminCond(userID int64) builder.Cond {
	return ownCond(userID).Or(accessCond(userID, builder.Gte{"mode": perm.AccessModeAdmin}))
}

// ContributedCond selects repositories of others where userID opened an issue or change request.
func ContributedCond(userID int64) builder.Cond {
	return builder.Neq{"`repository`.owner_id": userID}.And(
		builder.In("`repository`.id", builder.Select("repo_id").From("issue").Where(builder.Eq{"poster_id": userID})))
}

// Languages lists the primary languages of the repositories matching repoCond, sorted.
func Languages(ctx context.Context, repoCond builder.Cond) ([]string, error) {
	langs := make([]string, 0, 8)
	err := db.GetEngine(ctx).Table("language_stat").
		Where(builder.Eq{"is_primary": true}.And(builder.In("repo_id", builder.Select("id").From("repository").Where(repoCond)))).
		Distinct("language").OrderBy("language").Limit(maxLanguages).Find(&langs)
	return langs, err
}
