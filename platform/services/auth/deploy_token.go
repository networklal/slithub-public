// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth

import (
	"net/http"
	"time" // slithub: BR-IAM-05-020

	deploykey_model "gitea.dev/models/deploykey"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"

	slithub_deploytoken_model "gitea.dev/models/slithub/deploytoken" // slithub: BR-IAM-05-020
)

var _ Method = &DeployToken{}

// DeployToken authenticates a deploy key token given as HTTP basic auth credential.
// Only add it to an auth group where a repo scoped credential makes sense.
type DeployToken struct { // slithub: BR-IAM-05-020
	SlithubKind slithub_deploytoken_model.Kind // slithub: BR-IAM-05-020
} // slithub: BR-IAM-05-020

func (d *DeployToken) Name() string {
	return DeployTokenMethodName
}

// Verify returns a user that stands for the deploy key alone. Its permissions come from the key,
// see access_model.getDeployKeyRepoPermission, so the request can never reach another repository
// or exceed the access mode of the key.
func (d *DeployToken) Verify(req *http.Request, _ http.ResponseWriter, store DataStore, _ SessionStore) (*user_model.User, error) {
	basic := parseAuthBasic(req) // slithub: BR-IAM-05-020
	authToken := basic.authToken // slithub: BR-IAM-05-020
	if authToken == "" {
		return nil, nil //nolint:nilnil // the auth method is not applicable
	}

	key, err := deploykey_model.VerifyDeployKeyToken(req.Context(), authToken)
	if err != nil {
		if deploykey_model.IsErrDeployKeyNotExist(err) {
			return nil, nil //nolint:nilnil // not a deploy token, let the other methods try
		}
		return nil, err
	}
	if err := slithub_deploytoken_model.CheckUse(req.Context(), key.ID, basic.uname, basic.authToken == basic.uname, time.Now()); err != nil { // slithub: BR-IAM-05-020
		return nil, ErrUserAuthMessage("invalid deploy token") // slithub: BR-IAM-05-020
	} // slithub: BR-IAM-05-020
	if d.SlithubKind != "" { // slithub: BR-IAM-05-020
		_, scope, err := slithub_deploytoken_model.RegistryUser(req.Context(), key.ID, d.SlithubKind, time.Now()) // slithub: BR-IAM-05-020
		if err != nil {                                                                                           // slithub: BR-IAM-05-020
			return nil, ErrUserAuthMessage("deploy token has no scope for this registry") // slithub: BR-IAM-05-020
		} // slithub: BR-IAM-05-020
		store.GetData()["ApiTokenScope"] = scope // slithub: BR-IAM-05-020
	} // slithub: BR-IAM-05-020

	if err := deploykey_model.UpdateDeployKeyLastUsed(req.Context(), key.ID); err != nil {
		log.Error("UpdateDeployKeyUpdated: %v", err)
	}

	store.GetData()["LoginMethod"] = DeployTokenMethodName
	return user_model.NewDeployKeyUserWithKeyID(key.ID), nil
}
