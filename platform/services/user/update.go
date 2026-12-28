// Copyright 2024 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package user

import (
	"context"
	"errors" // slithub: BR-ORG-02-001
	"fmt"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"                                      // slithub: BR-ADMIN-01-030
	slithub_identity_model "gitea.dev/models/slithub/identity" // slithub: BR-ADMIN-01-012
	user_model "gitea.dev/models/user"
	password_module "gitea.dev/modules/auth/password"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	repo_service "gitea.dev/services/repository"             // slithub: BR-CR-08-005
	slithub_adminflag "gitea.dev/services/slithub/adminflag" // slithub: BR-ADMIN-01-030
	slithub_group "gitea.dev/services/slithub/group"         // slithub: BR-ORG-01-015
	slithub_invite "gitea.dev/services/slithub/invite"       // slithub: BR-ORG-02-027
	slithub_userclass "gitea.dev/services/slithub/userclass" // slithub: BR-IAM-04-026
)

type UpdateOptionField[T any] struct {
	FieldValue T
	FromSync   bool
}

func UpdateOptionFieldFromValue[T any](value T) optional.Option[UpdateOptionField[T]] {
	return optional.Some(UpdateOptionField[T]{FieldValue: value})
}

func UpdateOptionFieldFromSync[T any](value T) optional.Option[UpdateOptionField[T]] {
	return optional.Some(UpdateOptionField[T]{FieldValue: value, FromSync: true})
}

func UpdateOptionFieldFromPtr[T any](value *T) optional.Option[UpdateOptionField[T]] {
	if value == nil {
		return optional.None[UpdateOptionField[T]]()
	}
	return UpdateOptionFieldFromValue(*value)
}

type UpdateOptions struct {
	KeepEmailPrivate             optional.Option[bool]
	FullName                     optional.Option[string]
	Website                      optional.Option[string]
	Location                     optional.Option[string]
	Description                  optional.Option[string]
	AllowGitHook                 optional.Option[bool]
	AllowImportLocal             optional.Option[bool]
	MaxRepoCreation              optional.Option[int]
	IsRestricted                 optional.Option[bool]
	Visibility                   optional.Option[structs.VisibleType]
	KeepActivityPrivate          optional.Option[bool]
	Language                     optional.Option[string]
	Theme                        optional.Option[string]
	DiffViewStyle                optional.Option[string]
	AllowCreateOrganization      optional.Option[bool]
	IsActive                     optional.Option[bool]
	IsAdmin                      optional.Option[UpdateOptionField[bool]]
	UserType                     optional.Option[user_model.UserType]
	EmailNotificationsPreference optional.Option[string]
	SetLastLogin                 bool
	RepoAdminChangeTeamAccess    optional.Option[bool]
}

func UpdateUser(ctx context.Context, u *user_model.User, opts *UpdateOptions) error { // slithub: BR-ADMIN-01-030
	return db.WithTx(ctx, func(ctx context.Context) error { return updateUser(ctx, u, opts) }) // slithub: BR-ADMIN-01-030
} // slithub: BR-ADMIN-01-030
func updateUser(ctx context.Context, u *user_model.User, opts *UpdateOptions) error { // slithub: BR-ADMIN-01-030
	if opts.IsAdmin.Has() || opts.UserType.Has() { // slithub: BR-ORG-02-001
		if err := slithub_adminflag.LockTarget(ctx, u); err != nil { // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
	} // slithub: BR-ORG-02-001
	cols := make([]string, 0, 20)

	oldIsActive, oldIsRestricted, oldIsAdmin, oldVisibility, oldType := u.IsActive, u.IsRestricted, u.IsAdmin, u.Visibility, u.Type

	if opts.KeepEmailPrivate.Has() {
		u.KeepEmailPrivate = opts.KeepEmailPrivate.Value()

		cols = append(cols, "keep_email_private")
	}

	if opts.FullName.Has() {
		u.FullName = opts.FullName.Value()

		cols = append(cols, "full_name")
	}
	if opts.Website.Has() {
		u.Website = opts.Website.Value()

		cols = append(cols, "website")
	}
	if opts.Location.Has() {
		u.Location = opts.Location.Value()

		cols = append(cols, "location")
	}
	if opts.Description.Has() {
		u.Description = opts.Description.Value()

		cols = append(cols, "description")
	}
	if opts.Language.Has() {
		u.Language = opts.Language.Value()

		cols = append(cols, "language")
	}
	if opts.Theme.Has() {
		u.Theme = opts.Theme.Value()

		cols = append(cols, "theme")
	}
	if opts.DiffViewStyle.Has() {
		u.DiffViewStyle = opts.DiffViewStyle.Value()

		cols = append(cols, "diff_view_style")
	}

	if opts.AllowGitHook.Has() {
		u.AllowGitHook = opts.AllowGitHook.Value()

		cols = append(cols, "allow_git_hook")
	}
	if opts.AllowImportLocal.Has() {
		u.AllowImportLocal = opts.AllowImportLocal.Value()

		cols = append(cols, "allow_import_local")
	}

	if opts.MaxRepoCreation.Has() {
		u.MaxRepoCreation = opts.MaxRepoCreation.Value()

		cols = append(cols, "max_repo_creation")
	}

	if opts.IsActive.Has() {
		if err := slithub_identity_model.EndHold(ctx, u, opts.IsActive.Value()); err != nil { // slithub: BR-ADMIN-01-012
			return err // slithub: BR-ADMIN-01-012
		} // slithub: BR-ADMIN-01-012
		u.IsActive = opts.IsActive.Value()

		cols = append(cols, "is_active")
	}
	if opts.IsRestricted.Has() {
		u.IsRestricted = opts.IsRestricted.Value()
		if u.IsRestricted { // slithub: BR-IAM-04-026
			if err := slithub_userclass.DropAuditor(ctx, slithub_adminflag.Doer(ctx), u); err != nil { // slithub: BR-IAM-04-026
				return err // slithub: BR-IAM-04-026
			} // slithub: BR-IAM-04-026
		} // slithub: BR-IAM-04-026

		cols = append(cols, "is_restricted")
	}
	if opts.IsAdmin.Has() {
		if err := slithub_adminflag.Apply(ctx, slithub_adminflag.Doer(ctx), u, opts.IsAdmin.Value().FieldValue, opts.IsAdmin.Value().FromSync); err != nil { // slithub: BR-ADMIN-01-030
			return err // slithub: BR-ADMIN-01-030
		} // slithub: BR-ADMIN-01-030
	}

	// only validate and persist the visibility when it actually changes
	if opts.Visibility.Has() && opts.Visibility.Value() != u.Visibility {
		if !u.IsOrganization() && !setting.Service.AllowedUserVisibilityModesSlice.IsAllowedVisibility(opts.Visibility.Value()) {
			return fmt.Errorf("visibility mode not allowed: %s", opts.Visibility.Value().String())
		}
		if err := slithub_group.CheckVisibilityChange(ctx, u, opts.Visibility.Value()); err != nil { // slithub: BR-ORG-01-015
			return err // slithub: BR-ORG-01-015
		} // slithub: BR-ORG-01-015
		if err := slithub_invite.CheckGroupVisibilityChange(ctx, slithub_adminflag.Doer(ctx), u, opts.Visibility.Value()); err != nil { // slithub: BR-ORG-02-027
			return err // slithub: BR-ORG-02-027
		} // slithub: BR-ORG-02-027
		u.Visibility = opts.Visibility.Value()

		cols = append(cols, "visibility")
	}
	if opts.KeepActivityPrivate.Has() {
		u.KeepActivityPrivate = opts.KeepActivityPrivate.Value()

		cols = append(cols, "keep_activity_private")
	}

	if opts.AllowCreateOrganization.Has() {
		u.AllowCreateOrganization = opts.AllowCreateOrganization.Value()

		cols = append(cols, "allow_create_organization")
	}
	if opts.RepoAdminChangeTeamAccess.Has() {
		u.RepoAdminChangeTeamAccess = opts.RepoAdminChangeTeamAccess.Value()

		cols = append(cols, "repo_admin_change_team_access")
	}

	if opts.UserType.Has() && opts.UserType.Value() != u.Type {
		if err := CheckConvertUserType(u); err != nil {
			return err
		}
		u.Type = opts.UserType.Value()
		cols = append(cols, "type")
	}

	if opts.EmailNotificationsPreference.Has() {
		u.EmailNotificationsPreference = opts.EmailNotificationsPreference.Value()

		cols = append(cols, "email_notifications_preference")
	}

	if opts.SetLastLogin {
		u.SetLastLogin()

		cols = append(cols, "last_login_unix")
	}

	if len(cols) > 0 { // without a column xorm writes every field of the loaded account, also a stale block or password // slithub: BR-ORG-02-001
		if err := slithub_adminflag.UpdateUserCols(ctx, u, cols...); err != nil { // slithub: BR-IAM-03-018
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
	} // slithub: BR-ORG-02-001

	if u.IsActive != oldIsActive {
		audit.Record(ctx, audit_model.UserActive, u, "active", u.IsActive)
		if !db.InTransaction(ctx) { // slithub: BR-ORG-02-001
			return errEditLost // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
	}
	if u.IsAdmin != oldIsAdmin {
		audit.Record(ctx, audit_model.UserAdmin, u, "admin", u.IsAdmin)
		if !db.InTransaction(ctx) { // slithub: BR-ORG-02-001
			return errEditLost // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
	}
	if u.IsRestricted != oldIsRestricted {
		audit.Record(ctx, audit_model.UserRestricted, u, "restricted", u.IsRestricted)
		if !db.InTransaction(ctx) { // slithub: BR-ORG-02-001
			return errEditLost // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
	}
	if u.Visibility != oldVisibility {
		audit.Record(ctx, audit_model.UserVisibility, u, "old_visibility", oldVisibility.String(), "new_visibility", u.Visibility.String())
		if !db.InTransaction(ctx) { // slithub: BR-ORG-02-001
			return errEditLost // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		if err := repo_service.EnforceOwnerForks(ctx, u.ID); err != nil { // slithub: BR-CR-08-005: forks never expose more than their source
			return err // slithub: BR-CR-08-005
		} // slithub: BR-CR-08-005
	}
	if u.Type != oldType {
		audit.Record(ctx, audit_model.UserType, u, "user_type", u.Type.DisplayName())
		if !db.InTransaction(ctx) { // slithub: BR-ORG-02-001
			return errEditLost // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
	}

	return nil
}

type UpdateAuthOptions struct {
	LoginSource        optional.Option[int64]
	LoginName          optional.Option[string]
	Password           optional.Option[string]
	MustChangePassword optional.Option[bool]
	ProhibitLogin      optional.Option[bool]
}

// authChange is what prepareAuth set on the account and the write still has to store. // slithub: BR-ORG-02-001
type authChange struct { // slithub: BR-ORG-02-001
	cols               []string // slithub: BR-ORG-02-001
	loginSourceChanged bool     // slithub: BR-ORG-02-001
	authSourceName     string   // slithub: BR-ORG-02-001
	deleteAuthTokens   bool     // slithub: BR-ORG-02-001
} // slithub: BR-ORG-02-001

// UpdateAuth writes the present options and nothing else; a present ProhibitLogin is an explicit decision. // slithub: BR-ORG-02-001
func UpdateAuth(ctx context.Context, u *user_model.User, opts *UpdateAuthOptions) error { // slithub: BR-ORG-02-001
	change := &authChange{}                                                            // slithub: BR-ORG-02-001
	if err := prepareAuth(ctx, u, opts, password_module.IsPwned, change); err != nil { // slithub: BR-ORG-02-001
		return err // slithub: BR-ORG-02-001
	} // slithub: BR-ORG-02-001
	return writeAuth(ctx, u, opts, change) // slithub: BR-ORG-02-001
} // slithub: BR-ORG-02-001

// prepareAuth checks the options and sets them on u without writing; pwned is the only call to another host. // slithub: BR-ORG-02-001
func prepareAuth(ctx context.Context, u *user_model.User, opts *UpdateAuthOptions, pwned func(context.Context, string) error, change *authChange) error { // slithub: BR-ORG-02-001
	if u.IsTypeBot() && (opts.Password.Has() || opts.LoginSource.Value() != 0 || opts.LoginName.Value() != "") {
		return util.NewInvalidArgumentErrorf("a bot account cannot have a password or authentication source")
	}
	loginSourceChanged := false
	authSourceName := ""
	if opts.LoginSource.Has() {
		source, err := auth_model.GetSourceByID(ctx, opts.LoginSource.Value())
		if err != nil {
			return err
		}

		loginSourceChanged = u.LoginSource != source.ID
		authSourceName = source.Name

		u.LoginType = source.Type
		u.LoginSource = source.ID
		change.cols = append(change.cols, "login_type", "login_source") // slithub: BR-ORG-02-001
	}
	if opts.LoginName.Has() {
		u.LoginName = opts.LoginName.Value()
		change.cols = append(change.cols, "login_name") // slithub: BR-ORG-02-001
	}

	deleteAuthTokens := false
	if opts.Password.Has() && (u.IsLocal() || u.IsOAuth2()) {
		password := opts.Password.Value()

		if len(password) < setting.MinPasswordLength {
			return password_module.ErrMinLength
		}
		if !password_module.IsComplexEnough(password) {
			return password_module.ErrComplexity
		}
		if err := pwned(ctx, password); err != nil { // slithub: BR-ORG-02-001
			return err
		}

		if err := u.SetPassword(password); err != nil {
			return err
		}

		deleteAuthTokens = true
		change.cols = append(change.cols, "passwd", "passwd_hash_algo", "salt") // slithub: BR-ORG-02-001
	}

	if opts.MustChangePassword.Has() {
		u.MustChangePassword = opts.MustChangePassword.Value()
		change.cols = append(change.cols, "must_change_password") // slithub: BR-ORG-02-001
	} // slithub: BR-ORG-02-001
	change.loginSourceChanged, change.authSourceName, change.deleteAuthTokens = loginSourceChanged, authSourceName, deleteAuthTokens // slithub: BR-ORG-02-001
	return nil                                                                                                                       // slithub: BR-ORG-02-001
} // slithub: BR-ORG-02-001

// writeAuth stores the change of prepareAuth and the block in one transaction that holds the administrator lock. // slithub: BR-ORG-02-001
func writeAuth(ctx context.Context, u *user_model.User, opts *UpdateAuthOptions, change *authChange) error { // slithub: BR-ORG-02-001
	return db.WithTx(ctx, func(ctx context.Context) error { return writeAuthLocked(ctx, u, opts, change) }) // slithub: BR-ORG-02-001
} // slithub: BR-ORG-02-001

func writeAuthLocked(ctx context.Context, u *user_model.User, opts *UpdateAuthOptions, change *authChange) error { // slithub: BR-ORG-02-001
	locked := *u                                                       // u already carries the new login source // slithub: BR-ORG-02-001
	if err := slithub_adminflag.LockTarget(ctx, &locked); err != nil { // slithub: BR-ORG-02-001
		return err // slithub: BR-ORG-02-001
	} // slithub: BR-ORG-02-001
	u.IsAdmin, u.Type = locked.IsAdmin, locked.Type // slithub: BR-ORG-02-001
	if len(change.cols) > 0 {                       // slithub: BR-ORG-02-001
		if err := slithub_adminflag.UpdateUserCols(ctx, u, change.cols...); err != nil { // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
	} // slithub: BR-ORG-02-001
	if opts.ProhibitLogin.Has() { // slithub: BR-ORG-02-001
		if err := slithub_adminflag.SetBlock(ctx, u, opts.ProhibitLogin.Value()); err != nil { // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
	} // slithub: BR-ORG-02-001

	if change.deleteAuthTokens { // slithub: BR-ORG-02-001
		if err := auth_model.DeleteAuthTokensByUserID(ctx, u.ID); err != nil {
			return err
		}

		audit.Record(ctx, audit_model.UserPassword, u)
		if !db.InTransaction(ctx) { // slithub: BR-ORG-02-001
			return errEditLost // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
	}
	if change.loginSourceChanged { // slithub: BR-ORG-02-001
		audit.Record(ctx, audit_model.UserAuthenticationSource, u, "auth_source", change.authSourceName) // slithub: BR-ORG-02-001
		if !db.InTransaction(ctx) {                                                                      // slithub: BR-ORG-02-001
			return errEditLost // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
	}

	return nil
}

// AdminEditStage names the part of AdminEdit that failed; empty for a failure outside these parts. // slithub: BR-ORG-02-001
type AdminEditStage string // slithub: BR-ORG-02-001

const ( // slithub: BR-ORG-02-001
	AdminEditActor AdminEditStage = "actor" // the acting administrator may not act any more // slithub: BR-ORG-02-001
	AdminEditAuth  AdminEditStage = "auth"  // slithub: BR-ORG-02-001
	AdminEditEmail AdminEditStage = "email" // slithub: BR-ORG-02-001
	AdminEditUser  AdminEditStage = "user"  // slithub: BR-ORG-02-001
) // slithub: BR-ORG-02-001

// errEditLost ends an edit whose transaction a nested audit event closed: that event reports no error to its caller. // slithub: BR-ORG-02-001
var errEditLost = errors.New("the edit was rolled back because an audit event could not be written") // slithub: BR-ORG-02-001

// AdminEdit stores an administrator's edit of u completely or not at all (contract X17f 4.2). After a refusal u is as // slithub: BR-ORG-02-001
// loaded; after success it holds the stored account. // slithub: BR-ORG-02-001
func AdminEdit(ctx context.Context, doer, u *user_model.User, auth *UpdateAuthOptions, email optional.Option[string], opts *UpdateOptions) (stage AdminEditStage, err error) { // slithub: BR-ORG-02-001
	early := *u                                                                                    // the password rules and their network call run before any lock is held // slithub: BR-ORG-02-001
	if err := prepareAuth(ctx, &early, auth, password_module.IsPwned, &authChange{}); err != nil { // slithub: BR-ORG-02-001
		return AdminEditAuth, err // slithub: BR-ORG-02-001
	} // slithub: BR-ORG-02-001
	var work *user_model.User                              // slithub: BR-ORG-02-001
	err = db.WithTx(ctx, func(ctx context.Context) error { // slithub: BR-ORG-02-001
		if err := slithub_adminflag.Lock(ctx); err != nil { // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		if _, err := slithub_adminflag.FreshActor(ctx, doer); err != nil { // slithub: BR-ORG-02-001
			if errors.Is(err, slithub_adminflag.ErrActor) { // slithub: BR-ORG-02-001
				stage = AdminEditActor // slithub: BR-ORG-02-001
			} // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		if err := slithub_adminflag.LockTarget(ctx, &user_model.User{ID: u.ID}); err != nil { // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		var err error                                                  // slithub: BR-ORG-02-001
		if work, err = user_model.GetUserByID(ctx, u.ID); err != nil { // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		stage = AdminEditAuth                                                                                            // slithub: BR-ORG-02-001
		change := &authChange{}                                                                                          // slithub: BR-ORG-02-001
		if err := prepareAuth(ctx, work, auth, func(context.Context, string) error { return nil }, change); err != nil { // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		if err := writeAuth(ctx, work, auth, change); err != nil { // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		if !db.InTransaction(ctx) { // slithub: BR-ORG-02-001
			return errEditLost // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		if email.Has() { // slithub: BR-ORG-02-001
			stage = AdminEditEmail                                                       // slithub: BR-ORG-02-001
			if err := ReplacePrimaryEmailAddress(ctx, work, email.Value()); err != nil { // slithub: BR-ORG-02-001
				return err // slithub: BR-ORG-02-001
			} // slithub: BR-ORG-02-001
			if !db.InTransaction(ctx) { // slithub: BR-ORG-02-001
				return errEditLost // slithub: BR-ORG-02-001
			} // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		stage = AdminEditUser                               // slithub: BR-ORG-02-001
		if err := UpdateUser(ctx, work, opts); err != nil { // slithub: BR-ORG-02-001
			return err // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		if !db.InTransaction(ctx) { // slithub: BR-ORG-02-001
			return errEditLost // slithub: BR-ORG-02-001
		} // slithub: BR-ORG-02-001
		stage = "" // slithub: BR-ORG-02-001
		return nil // slithub: BR-ORG-02-001
	}) // slithub: BR-ORG-02-001
	if err != nil { // slithub: BR-ORG-02-001
		return stage, err // slithub: BR-ORG-02-001
	} // slithub: BR-ORG-02-001
	*u = *work     // slithub: BR-ORG-02-001
	return "", nil // slithub: BR-ORG-02-001
} // slithub: BR-ORG-02-001

func CheckConvertUserType(u *user_model.User) error {
	switch {
	case u.IsAdmin:
		return user_model.ErrBotCanNotBeAdmin
	case !u.IsIndividual() && !u.IsTypeBot():
		return user_model.ErrUserTypeCanNotConvert
	case !u.IsLocal():
		return user_model.ErrBotMustBeLocal
	}
	return nil
}
