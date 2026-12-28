// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package adminflag changes the site administrator flag in one audited transaction; services/user and
// services/slithub/identity both call it (X4-41, A-52 b, BR-ADMIN-01-030).
package adminflag

import (
	"context"
	"errors"
	"slices" // slithub: BR-GOV-02-001

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_adminmode_model "gitea.dev/models/slithub/adminmode"
	slithub_erasure_model "gitea.dev/models/slithub/erasure"
	slithub_identity_model "gitea.dev/models/slithub/identity"
	slithub_recovery_model "gitea.dev/models/slithub/recovery"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_userclass "gitea.dev/services/slithub/userclass"

	"xorm.io/builder"
)

var (
	ActionUserPromote = audit_model.Define("user_promote", "Granted site administrator rights.")
	ActionUserDemote  = audit_model.Define("user_demote", "Removed site administrator rights.")
)

// Doer is the actor of ctx: an explicit audit.WithDoer value, else the signed-in user, else the Ghost user (source
// sync, CLI type change; X5 section 2 default).
func Doer(ctx context.Context) *user_model.User {
	if u := audit.DoerFromContext(ctx); u != nil {
		return u
	}
	if u, ok := middleware.GetContextData(ctx)[middleware.ContextDataKeySignedUser].(*user_model.User); ok && u != nil {
		return u
	}
	return user_model.NewGhostUser()
}

// lockKey names the administrator lock among the PostgreSQL advisory locks; the platform takes no other one.
const lockKey int64 = 0x736c697468756201

// Lock serialises every change that can take away a site administrator until the transaction ends (contract X17f 2).
// Take it before any other lock. SQLite: the transaction is the only writer. An error means: do not go on.
func Lock(ctx context.Context) error {
	if !db.InTransaction(ctx) {
		return errors.New("adminflag.Lock needs a transaction")
	}
	switch {
	case setting.Database.Type.IsSQLite3():
		return nil
	case setting.Database.Type.IsPostgreSQL():
		_, err := db.GetEngine(ctx).Exec("SELECT pg_advisory_xact_lock(?)", lockKey)
		return err
	default: // not a platform database: the row lock of the base
		var ids []int64
		return db.GetEngine(ctx).Table("user").Cols("id").Where("is_admin = ? AND type = ?", true, user_model.UserTypeIndividual).Asc("id").ForUpdate().Find(&ids)
	}
}

// LockTarget takes Lock and the row of u, then refreshes the fields of u that decide: IsAdmin, Type, LoginSource.
// A deleted account gives ErrUserNotExist.
func LockTarget(ctx context.Context, u *user_model.User) error {
	if err := Lock(ctx); err != nil {
		return err
	}
	if err := slithub_adminmode_model.LockUser(ctx, u.ID); err != nil {
		return err
	}
	fresh, err := user_model.GetUserByID(ctx, u.ID)
	if err != nil {
		return err
	}
	u.IsAdmin, u.Type, u.LoginSource = fresh.IsAdmin, fresh.Type, fresh.LoginSource
	return nil
}

// ErrActor refuses an acting administrator who lost the flag, was blocked, made inactive or deleted while the call waited.
var ErrActor = util.NewPermissionDeniedErrorf("only a site administrator may do this")

// FreshActor reads the acting administrator again under Lock; ErrActor when the account may not act any more.
func FreshActor(ctx context.Context, doer *user_model.User) (*user_model.User, error) {
	u, err := user_model.GetUserByID(ctx, doer.ID)
	if user_model.IsErrUserNotExist(err) {
		return nil, ErrActor
	}
	if err != nil {
		return nil, err
	}
	if !u.IsAdmin || u.ProhibitLogin || !u.IsActive {
		return nil, ErrActor
	}
	return u, nil
}

// RefuseLastAdmin returns ErrDeleteLastAdminUser when u is an individual administrator and no regular administrator
// would remain without u (contract X17f 2). It reads the database, never u.IsAdmin. A decision that is followed by a
// write needs LockTarget first in the same transaction; without it the answer is only an early one.
func RefuseLastAdmin(ctx context.Context, u *user_model.User) error {
	admins := builder.Eq{"is_admin": true, "type": user_model.UserTypeIndividual}
	isAdmin, err := db.GetEngine(ctx).Table("user").Where(admins.And(builder.Eq{"id": u.ID})).Exist()
	if err != nil || !isAdmin {
		return err
	}
	var ids []int64 // the administrators who are not committed to deletion
	if err := db.GetEngine(ctx).Table("user").Cols("id").Where(admins.And(builder.Not{slithub_erasure_model.CommittedCond()})).Find(&ids); err != nil {
		return err
	}
	setup, err := slithub_recovery_model.GetSetup(ctx) // after the administrators, see contract X17f 2 (order of the two reads)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if id != u.ID && (setup == nil || id != setup.UserID) {
			return nil
		}
	}
	return user_model.ErrDeleteLastAdminUser{UID: u.ID}
}

// Apply sets u.IsAdmin to admin with the S1 checks and records user_promote or user_demote in the same
// transaction. Demoting the last regular administrator is refused, or skipped when fromSync (upstream rule).
func Apply(ctx context.Context, doer, u *user_model.User, admin, fromSync bool) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := LockTarget(ctx, u); err != nil {
			return err
		}
		if admin == u.IsAdmin {
			return nil
		}
		if err := slithub_identity_model.CheckAdminChange(ctx, u, admin, fromSync); err != nil {
			return err
		}
		if !admin {
			if err := RefuseLastAdmin(ctx, u); err != nil {
				if fromSync && user_model.IsErrDeleteLastAdminUser(err) {
					return nil
				}
				return err
			}
		}
		old := u.IsAdmin
		u.IsAdmin = admin
		var err error
		if admin && isSCIMBot(ctx, u) {
			// SCIM token Bot exception (D-84): upstream ValidateUser refuses is_admin on a Bot
			_, err = db.GetEngine(ctx).ID(u.ID).Cols("is_admin").Update(&user_model.User{IsAdmin: true})
		} else {
			err = user_model.UpdateUserCols(ctx, u, "is_admin")
		}
		if err != nil {
			u.IsAdmin = old
			return err
		}
		action := ActionUserDemote
		if admin {
			action = ActionUserPromote
			// an administrator is never an auditor (S27 D1, X11-09)
			n, err := slithub_userclass_model.DeleteRow(ctx, u.ID)
			if err != nil {
				return err
			}
			if n > 0 {
				if err := slithub_audit.RecordTx(ctx, doer, slithub_userclass.ActionUserClassChange, audit.ScopeFromUser(u),
					map[string]any{"class": slithub_userclass_model.ClassAuditor, "is_restricted": u.IsRestricted},
					map[string]any{"class": slithub_userclass_model.ClassInternal, "is_restricted": u.IsRestricted}); err != nil {
					return err
				}
			}
		}
		return slithub_audit.RecordTx(ctx, doer, action, audit.ScopeFromUser(u), map[string]any{"is_admin": old}, map[string]any{"is_admin": admin})
	})
}

func isSCIMBot(ctx context.Context, u *user_model.User) bool {
	return u.IsTypeBot() && slithub_scim_model.IsTokenAccount(ctx, u.ID)
}

// UpdateUserCols is upstream's UpdateUserCols, except for the SCIM token account Bot as administrator: upstream
// ValidateUser refuses is_admin on a Bot, so the other rules are checked on a copy without it and the columns are
// written by ID (D-84, the admin edit page).
func UpdateUserCols(ctx context.Context, u *user_model.User, cols ...string) error {
	// only a rights or sign-in column is recorded: every sign-in writes its time through here // slithub: BR-GOV-02-001
	if !slices.ContainsFunc(cols, func(c string) bool { return slices.Contains(rightsCols, c) }) { // slithub: BR-GOV-02-001
		return updateUserCols(ctx, u, cols...) // slithub: BR-GOV-02-001
	} // slithub: BR-GOV-02-001
	return slithub_audit.Change(ctx, Doer(ctx), slithub_audit.Kind{Update: slithub_audit.ActionUserRightsUpdate}, audit.ScopeFromUser(u), // slithub: BR-GOV-02-001
		func(ctx context.Context) (map[string]any, error) { return rightsState(ctx, u.ID) }, // slithub: BR-GOV-02-001
		func(ctx context.Context) error { return updateUserCols(ctx, u, cols...) })          // slithub: BR-GOV-02-001
} // slithub: BR-GOV-02-001

var rightsCols = []string{ // slithub: BR-GOV-02-001
	"type", "login_source", "login_name", "must_change_password", "allow_git_hook", "allow_import_local", // slithub: BR-GOV-02-001
	"max_repo_creation", "allow_create_organization", "repo_admin_change_team_access", // slithub: BR-GOV-02-001
} // slithub: BR-GOV-02-001

func rightsState(ctx context.Context, id int64) (map[string]any, error) { // slithub: BR-GOV-02-001
	u, err := user_model.GetUserByID(ctx, id) // slithub: BR-GOV-02-001
	if err != nil {                           // slithub: BR-GOV-02-001
		return nil, err // slithub: BR-GOV-02-001
	} // slithub: BR-GOV-02-001
	return map[string]any{ // slithub: BR-GOV-02-001
		"type": u.Type, "login_source": u.LoginSource, "login_name": slithub_audit.Secret(u.LoginName), // a directory name can hold a person's name // slithub: BR-GOV-02-001
		"must_change_password": u.MustChangePassword, "allow_git_hook": u.AllowGitHook, "allow_import_local": u.AllowImportLocal, // slithub: BR-GOV-02-001
		"max_repo_creation": u.MaxRepoCreation, "allow_create_organization": u.AllowCreateOrganization, // slithub: BR-GOV-02-001
		"repo_admin_change_team_access": u.RepoAdminChangeTeamAccess, // slithub: BR-GOV-02-001
	}, nil // slithub: BR-GOV-02-001
} // slithub: BR-GOV-02-001

func updateUserCols(ctx context.Context, u *user_model.User, cols ...string) error { // slithub: BR-GOV-02-001
	if !u.IsAdmin || !isSCIMBot(ctx, u) {
		return user_model.UpdateUserCols(ctx, u, cols...)
	}
	cp := *u
	cp.IsAdmin = false
	if err := user_model.ValidateUser(&cp, cols...); err != nil {
		return err
	}
	_, err := db.GetEngine(ctx).ID(u.ID).Cols(cols...).Update(u)
	return err
}
