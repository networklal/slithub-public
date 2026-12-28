// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package scim stores the SCIM mappings of contract S24 (BR-IAM-03-015 to -019) in the side table
// slithub_scim_mapping: a provisioned user, a linked team, or the row of the SCIM token.
package scim

import (
	"context"

	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

// Mapping kinds (section 3).
const (
	KindUser  = "user"
	KindGroup = "group"
	KindToken = "token"
)

// Mapping is a row of slithub_scim_mapping.
type Mapping struct {
	ID                 int64              `xorm:"pk autoincr"`
	Kind               string             `xorm:"VARCHAR(8) NOT NULL UNIQUE(kind_local) INDEX(kind_external)"`
	LocalID            int64              `xorm:"NOT NULL UNIQUE(kind_local)"`
	ExternalID         string             `xorm:"VARCHAR(255) NOT NULL DEFAULT '' INDEX(kind_external)"`
	UserName           string             `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	TokenID            int64              `xorm:"NOT NULL DEFAULT 0"`
	DeprovisionedUnix  timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	PriorProhibitLogin bool               `xorm:"NOT NULL DEFAULT false"`
	PriorIsActive      bool               `xorm:"NOT NULL DEFAULT true"`
	CreatedUnix        timeutil.TimeStamp `xorm:"created NOT NULL"`
	UpdatedUnix        timeutil.TimeStamp `xorm:"updated NOT NULL"`
}

func (Mapping) TableName() string { return "slithub_scim_mapping" }

func init() {
	db.RegisterModel(new(Mapping))
}

func getBy(ctx context.Context, cond builder.Cond) (*Mapping, error) {
	m := &Mapping{}
	has, err := db.GetEngine(ctx).Where(cond).Get(m)
	if err != nil || !has {
		return nil, err
	}
	return m, nil
}

// Get returns the mapping of kind for localID, nil without one.
func Get(ctx context.Context, kind string, localID int64) (*Mapping, error) {
	return getBy(ctx, builder.Eq{"kind": kind, "local_id": localID})
}

// GetByExternal returns the mapping of kind with externalID, nil without one or for an empty externalID.
func GetByExternal(ctx context.Context, kind, externalID string) (*Mapping, error) {
	if externalID == "" {
		return nil, nil
	}
	return getBy(ctx, builder.Eq{"kind": kind, "external_id": externalID})
}

// Insert stores a new mapping.
func Insert(ctx context.Context, m *Mapping) error {
	return db.Insert(ctx, m)
}

// Update writes cols of m (always WHERE id).
func Update(ctx context.Context, m *Mapping, cols ...string) error {
	_, err := db.GetEngine(ctx).ID(m.ID).Cols(append(cols, "updated_unix")...).Update(m)
	return err
}

// Delete removes the mapping id.
func Delete(ctx context.Context, id int64) error {
	_, err := db.GetEngine(ctx).ID(id).Delete(new(Mapping))
	return err
}

// DeleteGroupRowsOfOrg removes the group mappings of the teams of organisation orgID (X11-33, group purge).
func DeleteGroupRowsOfOrg(ctx context.Context, orgID int64) (int64, error) {
	return db.GetEngine(ctx).Where(builder.Eq{"kind": KindGroup}.
		And(builder.In("local_id", builder.Select("id").From("team").Where(builder.Eq{"org_id": orgID})))).Delete(new(Mapping))
}

// List returns the mappings of kind matching filter (nil for all), ordered by id, from the 0-based start, at most
// count rows, and the total count.
func List(ctx context.Context, kind string, filter builder.Cond, start, count int) ([]*Mapping, int64, error) {
	cond := builder.NewCond().And(builder.Eq{"kind": kind})
	if filter != nil {
		cond = cond.And(filter)
	}
	total, err := db.GetEngine(ctx).Where(cond).Count(new(Mapping))
	if err != nil {
		return nil, 0, err
	}
	rows := make([]*Mapping, 0, count)
	if count <= 0 {
		return rows, total, nil
	}
	return rows, total, db.GetEngine(ctx).Where(cond).OrderBy("id").Limit(count, start).Find(&rows)
}

// TokenRow returns the single mapping of kind token, nil without one.
func TokenRow(ctx context.Context) (*Mapping, error) {
	return getBy(ctx, builder.Eq{"kind": KindToken})
}

func exists(ctx context.Context, kind string, userID int64) bool {
	has, err := db.GetEngine(ctx).Where(builder.Eq{"kind": kind, "local_id": userID}).Exist(new(Mapping))
	if err != nil {
		log.Error("scim mapping lookup of user %d: %v", userID, err)
		return false
	}
	return has
}

// IsTokenAccount reports whether userID is the SCIM token account (D3).
func IsTokenAccount(ctx context.Context, userID int64) bool {
	return exists(ctx, KindToken, userID)
}

// IsSCIMUser reports whether userID is a SCIM-provisioned user (D15, D19).
func IsSCIMUser(ctx context.Context, userID int64) bool {
	return exists(ctx, KindUser, userID)
}

// IsSCIMUserErr reports whether userID is a SCIM-provisioned user and returns the lookup error, for the managed-user
// rules that refuse on it (contract X13 4.5).
func IsSCIMUserErr(ctx context.Context, userID int64) (bool, error) {
	return db.GetEngine(ctx).Where(builder.Eq{"kind": KindUser, "local_id": userID}).Exist(new(Mapping))
}

// KeepDeprovisioned drops the deprovisioned SCIM users from users, so the inactive-account purge keeps them (D11, H9).
func KeepDeprovisioned(ctx context.Context, users []*user_model.User) []*user_model.User {
	if len(users) == 0 {
		return users
	}
	ids := make([]int64, 0, len(users))
	for _, u := range users {
		ids = append(ids, u.ID)
	}
	var keep []int64
	if err := db.GetEngine(ctx).Table("slithub_scim_mapping").Cols("local_id").
		Where(builder.Eq{"kind": KindUser}.And(builder.In("local_id", ids), builder.Gt{"deprovisioned_unix": 0})).Find(&keep); err != nil {
		log.Error("scim deprovisioned lookup: %v", err)
		return nil // shortcut: on a lookup error purge nobody this run
	}
	if len(keep) == 0 {
		return users
	}
	skip := make(map[int64]bool, len(keep))
	for _, id := range keep {
		skip[id] = true
	}
	out := make([]*user_model.User, 0, len(users))
	for _, u := range users {
		if !skip[u.ID] {
			out = append(out, u)
		}
	}
	return out
}

// DeleteUserRows removes the user and token rows of userID (C2 cleaner).
func DeleteUserRows(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where(builder.In("kind", KindUser, KindToken).And(builder.Eq{"local_id": userID})).Delete(new(Mapping))
}
