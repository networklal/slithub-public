// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package userclass holds the user classes of contract S27 (BR-IAM-04-025, BR-IAM-04-026): internal, external
// (upstream user.is_restricted, or a listed sign-in source computed at request time) and auditor (a row in
// slithub_user_class). It imports neither models/organization nor models/repo: models/perm/access imports it.
package userclass

import (
	"context"
	"strings"

	"gitea.dev/models/db"
	perm_model "gitea.dev/models/perm"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/cache"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

func init() {
	db.RegisterModel(new(UserClass))
}

// Classes of an account (D1).
const (
	ClassInternal = "internal"
	ClassExternal = "external"
	ClassAuditor  = "auditor"
)

// Request cache groups (modules/cache context cache).
const (
	cacheAuditor = "slithub_userclass"
	cacheSource  = "slithub_userclass_source"
)

// UserClass is the side row of an account with a stored class (only auditor is stored, D1).
type UserClass struct {
	UserID      int64              `xorm:"pk"`
	Class       string             `xorm:"VARCHAR(16) NOT NULL"`
	UpdatedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (UserClass) TableName() string { return "slithub_user_class" }

// GetClass returns the stored class of userID ("" without a row); never cached, so a change in the same
// request is seen.
func GetClass(ctx context.Context, userID int64) (string, error) {
	row := &UserClass{}
	has, err := db.GetEngine(ctx).Where("user_id = ?", userID).Get(row)
	if err != nil || !has {
		return "", err
	}
	return row.Class, nil
}

// SetAuditorRow writes or removes the auditor row of userID inside the caller's transaction.
func SetAuditorRow(ctx context.Context, userID int64, auditor bool) error {
	if !auditor {
		_, err := DeleteRow(ctx, userID)
		return err
	}
	if _, err := DeleteRow(ctx, userID); err != nil {
		return err
	}
	return db.Insert(ctx, &UserClass{UserID: userID, Class: ClassAuditor, UpdatedUnix: timeutil.TimeStampNow()})
}

// AuditorRowCond holds when userID has the auditor row, for queries that are built without a context.
func AuditorRowCond(userID int64) builder.Cond {
	return builder.Exists(builder.Select("1").From("slithub_user_class").Where(builder.Eq{"user_id": userID, "class": ClassAuditor}))
}

// DeleteRow removes the row of userID (C2 cleaner and class changes).
func DeleteRow(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("user_id = ?", userID).Delete(new(UserClass))
}

func isAuditor(ctx context.Context, userID int64) (bool, error) {
	return cache.GetWithContextCache(ctx, cacheAuditor, userID, func(ctx context.Context, id int64) (bool, error) {
		c, err := GetClass(ctx, id)
		return c == ClassAuditor, err
	})
}

func listedSources() []string {
	var names []string
	for n := range strings.SplitSeq(registry.String(registry.KeyUserclassExternalSources, registry.Scope{Kind: registry.ScopeInstance}), ",") {
		if n = strings.TrimSpace(n); n != "" {
			names = append(names, n)
		}
	}
	return names
}

// ExternalBySource reports whether u signs in through a listed source: its login_source, or a source of one of
// its external_login_user rows (D7). With an empty list it makes no query.
func ExternalBySource(ctx context.Context, u *user_model.User) (bool, error) {
	names := listedSources()
	if u == nil || u.ID <= 0 || len(names) == 0 {
		return false, nil
	}
	return cache.GetWithContextCache(ctx, cacheSource, u.ID, func(ctx context.Context, id int64) (bool, error) {
		return db.GetEngine(ctx).Table("login_source").Where(builder.In("name", names)).
			And(builder.Or(builder.Eq{"id": u.LoginSource},
				builder.In("id", builder.Select("login_source_id").From("external_login_user").Where(builder.Eq{"user_id": id})))).
			Exist()
	})
}

// Effective returns u, or a shallow copy with IsRestricted true when u is an individual, not an administrator
// (X11-11), not restricted, not an auditor, and signs in through a listed source (D7). The copy is never written. A read error fails closed.
func Effective(ctx context.Context, u *user_model.User) *user_model.User {
	if u == nil || u.ID <= 0 || !u.IsIndividual() || u.IsRestricted || u.IsAdmin || len(listedSources()) == 0 {
		return u
	}
	aud, err := isAuditor(ctx, u.ID)
	if err == nil && aud {
		return u
	}
	listed := false
	if err == nil {
		listed, err = ExternalBySource(ctx, u)
	}
	if err != nil {
		log.Error("userclass: reading the class of user %d failed, treating it as external: %v", u.ID, err)
	}
	if err == nil && !listed {
		return u
	}
	c := *u
	c.IsRestricted = true
	return &c
}

type noAuditorReadKey struct{}

// WithoutAuditorRead returns a context in which AuditorMayRead is false (the permission without the class, D3).
func WithoutAuditorRead(ctx context.Context) context.Context {
	return context.WithValue(ctx, noAuditorReadKey{}, true)
}

// AuditorMayRead is the read-only predicate of the auditor class (D2); call it only on read paths.
func AuditorMayRead(ctx context.Context, doer *user_model.User) bool {
	if doer == nil || doer.ID <= 0 || !doer.IsIndividual() || doer.IsAdmin || doer.IsRestricted {
		return false
	}
	if off, _ := ctx.Value(noAuditorReadKey{}).(bool); off {
		return false
	}
	aud, err := isAuditor(ctx, doer.ID)
	if err != nil {
		log.Error("userclass: reading the auditor row of user %d failed: %v", doer.ID, err)
		return false
	}
	return aud
}

// AuditorFloor raises mode and every unit mode below read to read for an auditor (D2); it never raises above read.
// A nil unitsMode stays nil, so mode applies to every unit.
func AuditorFloor(ctx context.Context, doer *user_model.User, mode perm_model.AccessMode, unitsMode map[unit.Type]perm_model.AccessMode) perm_model.AccessMode {
	if !AuditorMayRead(ctx, doer) {
		return mode
	}
	for t, m := range unitsMode {
		unitsMode[t] = max(m, perm_model.AccessModeRead)
	}
	return max(mode, perm_model.AccessModeRead)
}

// Class returns the class of u and whether the external class comes from a listed source (D9: an auditor row
// beats the list, the list beats a manual internal).
func Class(ctx context.Context, u *user_model.User) (string, bool, error) {
	c, err := GetClass(ctx, u.ID)
	if err != nil {
		return "", false, err
	}
	if c == ClassAuditor {
		return ClassAuditor, false, nil
	}
	if u.IsRestricted {
		return ClassExternal, false, nil
	}
	listed, err := ExternalBySource(ctx, u)
	if err != nil {
		return "", false, err
	}
	if listed {
		return ClassExternal, true, nil
	}
	return ClassInternal, false, nil
}
