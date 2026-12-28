// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package packages

import (
	"net/http"
	"time" // slithub: BR-IAM-05-020

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/services/auth"
	"gitea.dev/services/packages"

	slithub_deploytoken_model "gitea.dev/models/slithub/deploytoken" // slithub: BR-IAM-05-020
	slithub_tokenscope_model "gitea.dev/models/slithub/tokenscope"   // slithub: BR-IAM-05-015
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"       // slithub: BR-IAM-06-029
)

var _ auth.Method = &Auth{}

// Auth is for conan and container
type Auth struct {
	AllowGhostUser bool
	SlithubKind    slithub_deploytoken_model.Kind // slithub: BR-IAM-05-020
}

func (a *Auth) Name() string {
	return "packages"
}

// Verify extracts the user from the Bearer token
func (a *Auth) Verify(req *http.Request, w http.ResponseWriter, store auth.DataStore, sess auth.SessionStore) (*user_model.User, error) {
	packageMeta, err := packages.ParseAuthorizationRequest(req)
	if err != nil {
		log.Trace("ParseAuthorizationToken: %v", err)
		return nil, err
	}

	if packageMeta == nil || packageMeta.UserID == 0 {
		return nil, nil //nolint:nilnil // the auth method is not applicable
	}

	var u *user_model.User
	switch packageMeta.UserID {
	case user_model.GhostUserID:
		if !a.AllowGhostUser {
			return nil, nil //nolint:nilnil // the auth method is not applicable
		}
		u = user_model.NewGhostUser()
	case user_model.ActionsUserID:
		u = user_model.NewActionsUserWithTaskID(packageMeta.ActionsUserTaskID)
	case user_model.DeployKeyUserID: // slithub: BR-IAM-05-020
		if u, packageMeta.Scope, err = slithub_deploytoken_model.RegistryUserJWT(req.Context(), packageMeta.SlithubDeployKey, a.SlithubKind, time.Now(), packageMeta.SlithubNotBefore); err != nil { // slithub: BR-IAM-05-020
			return nil, auth.ErrUserAuthMessage("invalid deploy token") // slithub: BR-IAM-05-020
		} // slithub: BR-IAM-05-020
	default:
		u, err = user_model.GetUserByID(req.Context(), packageMeta.UserID)
		if err != nil {
			return nil, err
		}
		if slithub_ssoenforce.RevokedJWT(req.Context(), u.ID, packageMeta.SlithubNotBefore, 0) { // slithub: BR-IAM-06-029
			return nil, auth.ErrUserAuthMessage(slithub_ssoenforce.RevokedMessage) // slithub: BR-IAM-06-029
		} // slithub: BR-IAM-06-029
	}

	if packageMeta.Scope != "" {
		store.GetData()["ApiTokenScope"] = packageMeta.Scope
	}
	if packageMeta.SlithubGrantID != 0 { // slithub: BR-IAM-05-015
		slithub_tokenscope_model.SetGrantCredential(store.GetData(), packageMeta.SlithubGrantID) // slithub: BR-IAM-05-015
	} // slithub: BR-IAM-05-015

	return u, nil
}
