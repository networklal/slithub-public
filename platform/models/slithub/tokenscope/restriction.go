// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package tokenscope stores token restrictions, project and group tokens and reads the token policies (contract S26,
// BR-IAM-05-003, -008, -013). No package below it imports it: models/slithub/credential never does.
package tokenscope

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

func init() {
	db.RegisterModel(new(Restriction))
	db.RegisterModel(new(RestrictionRepo))
	db.RegisterModel(new(ResourceToken))
}

// Restriction limits an access token to one owner and, with RepoIDs, to those repositories of it (side table of
// access_token.id). It cannot be removed once set, only replaced.
type Restriction struct {
	TokenID     int64              `xorm:"pk"`
	OwnerID     int64              `xorm:"INDEX NOT NULL"`
	CreatedBy   int64              `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
	RepoIDs     []int64            `xorm:"-"`
}

func (Restriction) TableName() string { return "slithub_token_restriction" }

// RestrictionRepo is one repository of a restriction.
type RestrictionRepo struct {
	ID      int64 `xorm:"pk autoincr"`
	TokenID int64 `xorm:"NOT NULL UNIQUE(token_repo)"`
	RepoID  int64 `xorm:"NOT NULL UNIQUE(token_repo) INDEX"`
}

func (RestrictionRepo) TableName() string { return "slithub_token_restriction_repo" }

// GetRestriction returns the restriction of tokenID with its repositories, or nil when the token has none.
func GetRestriction(ctx context.Context, tokenID int64) (*Restriction, error) {
	r := &Restriction{}
	has, err := db.GetEngine(ctx).Where("token_id = ?", tokenID).Get(r)
	if err != nil || !has {
		return nil, err
	}
	if err := db.GetEngine(ctx).Table("slithub_token_restriction_repo").Where("token_id = ?", tokenID).Asc("repo_id").Cols("repo_id").Find(&r.RepoIDs); err != nil {
		return nil, err
	}
	return r, nil
}

// SaveRestriction replaces the restriction of r.TokenID and its repositories.
func SaveRestriction(ctx context.Context, r *Restriction) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		e := db.GetEngine(ctx)
		if _, err := e.Where("token_id = ?", r.TokenID).Delete(new(RestrictionRepo)); err != nil {
			return err
		}
		if _, err := e.Where("token_id = ?", r.TokenID).Delete(new(Restriction)); err != nil {
			return err
		}
		if r.CreatedUnix == 0 {
			r.CreatedUnix = timeutil.TimeStampNow()
		}
		if err := db.Insert(ctx, r); err != nil {
			return err
		}
		for _, id := range r.RepoIDs {
			if err := db.Insert(ctx, &RestrictionRepo{TokenID: r.TokenID, RepoID: id}); err != nil {
				return err
			}
		}
		return nil
	})
}

// Allows reports whether the restriction lets a token reach repository repoID of ownerID (repoID 0: an owner target).
// A restriction with selected repositories admits owner targets for reads only (A-131 D-79).
func (r *Restriction) Allows(ownerID, repoID int64, read bool) bool {
	if ownerID != r.OwnerID {
		return false
	}
	if len(r.RepoIDs) == 0 {
		return true
	}
	if repoID == 0 {
		return read
	}
	for _, id := range r.RepoIDs {
		if id == repoID {
			return true
		}
	}
	return false
}

// DeleteUserRows deletes the restrictions of the tokens of userID and its project or group token row; it is the
// erasure cleaner of the three tables (X4-29).
func DeleteUserRows(ctx context.Context, userID int64) (int64, error) {
	e := db.GetEngine(ctx)
	const tokens = "token_id IN (SELECT id FROM access_token WHERE uid = ?)"
	a, err := e.Where(tokens, userID).Delete(new(RestrictionRepo))
	if err != nil {
		return a, err
	}
	b, err := e.Where(tokens, userID).Delete(new(Restriction))
	if err != nil {
		return a + b, err
	}
	c, err := e.Where("user_id = ?", userID).Delete(new(ResourceToken))
	return a + b + c, err
}
