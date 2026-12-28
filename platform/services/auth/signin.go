// Copyright 2021 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"strings"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_recovery_model "gitea.dev/models/slithub/recovery" // slithub: BR-IAM-03-023
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/slithub/registry" // slithub: BR-IAM-03-020
	"gitea.dev/services/auth/source/oauth2"
	"gitea.dev/services/auth/source/smtp"
	slithub_directory "gitea.dev/services/slithub/directory" // slithub: BR-IAM-02-033
	slithub_signin "gitea.dev/services/slithub/signin"       // slithub: BR-IAM-01-033

	_ "gitea.dev/services/auth/source/db"   // register the sources (and below)
	_ "gitea.dev/services/auth/source/ldap" // register the ldap source
	_ "gitea.dev/services/auth/source/pam"  // register the pam source
	_ "gitea.dev/services/auth/source/sspi" // register the sspi source

	"xorm.io/builder"
)

// UserSignIn validates user name and password.
func UserSignIn(ctx context.Context, username, password string) (*user_model.User, *auth.Source, error) {
	var user *user_model.User
	isEmail := false
	if strings.Contains(username, "@") {
		isEmail = true
		// check same email
		emailAddress, has, err := db.Get[user_model.EmailAddress](ctx, builder.Eq{"lower_email": strings.ToLower(strings.TrimSpace(username))})
		if err != nil {
			return nil, nil, err
		}
		if has {
			if !emailAddress.IsActivated {
				return nil, nil, user_model.ErrEmailAddressNotExist{
					Email: username,
				}
			}
			user = &user_model.User{ID: emailAddress.UID}
		}
	} else {
		trimmedUsername := strings.TrimSpace(username)
		if len(trimmedUsername) == 0 {
			return nil, nil, user_model.ErrUserNotExist{Name: username}
		}

		user = &user_model.User{LowerName: strings.ToLower(trimmedUsername)}
	}

	if user != nil {
		var hasUser bool
		var err error
		if user.ID > 0 {
			user, err = user_model.GetUserByID(ctx, user.ID)
			if err != nil && !user_model.IsErrUserNotExist(err) {
				return nil, nil, err
			}
			if user != nil && user.Type != user_model.UserTypeIndividual {
				return nil, nil, user_model.ErrUserNotExist{Name: username}
			}
			hasUser = user != nil
		} else if user.LowerName != "" {
			user, err = user_model.GetIndividualUserByName(ctx, user.LowerName)
			if err != nil && !user_model.IsErrUserNotExist(err) {
				return nil, nil, err
			}
			hasUser = user != nil
		}

		if hasUser {
			if slithub_recovery_model.IsSetupUser(ctx, user.ID) { // slithub: BR-IAM-03-023
				return nil, nil, slithub_recovery_model.ErrSetupPassword // slithub: BR-IAM-03-023
			} // slithub: BR-IAM-03-023
			if slithub_signin.FederatedBlocked(ctx, user) { // slithub: BR-IAM-01-005
				return nil, nil, slithub_signin.ErrFederatedPassword // slithub: BR-IAM-01-005
			} // slithub: BR-IAM-01-005
			source, err := auth.GetSourceByID(ctx, user.LoginSource)
			if err != nil {
				return nil, nil, err
			}

			if !slithub_directory.SigninAllowed(ctx, source) { // slithub: BR-IAM-02-033
				return nil, nil, oauth2.ErrAuthSourceNotActivated
			}

			authenticator, ok := source.Cfg.(PasswordAuthenticator)
			if !ok {
				return nil, nil, smtp.ErrUnsupportedLoginType
			}

			user, err := slithub_signin.Authenticate(ctx, authenticator.Authenticate, user, user.LoginName, password) // slithub: BR-IAM-01-033
			if err != nil {
				return nil, nil, err
			}
			if slithub_signin.Refused(ctx, user, registry.KeyIdPOnlyPassword) { // slithub: BR-IAM-03-020
				return nil, nil, slithub_signin.ErrIdPOnly // slithub: BR-IAM-03-020
			} // slithub: BR-IAM-03-020

			// WARN: DON'T check user.IsActive, that will be checked on reqSign so that
			// user could be hint to resend confirm email.
			if user.ProhibitLogin {
				return nil, nil, user_model.ErrUserProhibitLogin{UID: user.ID, Name: user.Name}
			}

			return user, source, nil
		}
	}

	sources, err := db.Find[auth.Source](ctx, auth.FindSourcesOptions{
		IsActive: optional.Some(true),
	})
	if err != nil {
		return nil, nil, err
	}

	for _, source := range sources {
		if !slithub_directory.SigninAllowed(ctx, source) { // slithub: BR-IAM-02-033
			// don't try to authenticate non-active sources
			continue
		}

		authenticator, ok := source.Cfg.(PasswordAuthenticator)
		if !ok {
			continue
		}

		authUser, err := slithub_signin.AuthenticateSource(ctx, source, authenticator.Authenticate, username, password) // slithub: BR-IAM-01-033

		if err == nil {
			switch {
			case !authUser.IsIndividual():
				err = user_model.ErrUserNotExist{Name: username}
			case authUser.ProhibitLogin:
				err = user_model.ErrUserProhibitLogin{UID: authUser.ID, Name: authUser.Name}
			case slithub_signin.FederatedBlocked(ctx, authUser): // slithub: BR-IAM-01-005
				err = slithub_signin.ErrFederatedPassword // slithub: BR-IAM-01-005
			case slithub_signin.Refused(ctx, authUser, registry.KeyIdPOnlyPassword): // slithub: BR-IAM-03-020
				err = slithub_signin.ErrIdPOnly // slithub: BR-IAM-03-020
			default:
				return authUser, source, nil
			}
		}

		if user_model.IsErrUserNotExist(err) {
			log.Debug("Failed to login '%s' via '%s': %v", username, source.Name, err)
		} else {
			log.Warn("Failed to login '%s' via '%s': %v", username, source.Name, err)
		}
	}

	if isEmail {
		return nil, nil, user_model.ErrEmailAddressNotExist{Email: username}
	}

	return nil, nil, user_model.ErrUserNotExist{Name: username}
}
