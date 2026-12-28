// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub // slithub: BR-ADMIN-08-010

import (
	"net/http"

	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/services/context"
)

// AskGitSignIn answers 401 with the challenge that makes a Git client send its password.
func AskGitSignIn(ctx *context.Context) {
	// TODO: support digit auth - which would be Authorization header with digit
	if setting.OAuth2.Enabled {
		// `Basic realm="Gitea"` tells the GCM to use builtin OAuth2 application: https://github.com/git-ecosystem/git-credential-manager/pull/1442
		ctx.Resp.Header().Set("WWW-Authenticate", `Basic realm="Gitea"`)
	} else {
		// If OAuth2 is disabled, then use another realm to avoid GCM OAuth2 attempt
		ctx.Resp.Header().Set("WWW-Authenticate", `Basic realm="Gitea (Basic Auth)"`)
	}
	ctx.HTTPError(http.StatusUnauthorized)
}

// GitOwner assigns the owner of a Git over HTTP address. Where sign-in is required it asks for it before any lookup,
// so a missing and a real name answer alike.
func GitOwner(ctx *context.Context) {
	if setting.Service.RequireSignInViewStrict && !ctx.IsSigned {
		AskGitSignIn(ctx)
		return
	}
	name := ctx.PathParam("username")
	owner, err := user_model.GetUserByName(ctx, name)
	if user_model.IsErrUserNotExist(err) { // an old name is served in place: Git follows no redirect after the 401 (BR-REPO-01-017)
		var id int64
		if id, err = user_model.LookupUserRedirect(ctx, name); err == nil {
			owner, err = user_model.GetUserByID(ctx, id)
		}
	}
	switch {
	case user_model.IsErrUserNotExist(err), user_model.IsErrUserRedirectNotExist(err):
		ctx.PlainText(http.StatusNotFound, "Repository not found")
	case err != nil:
		ctx.ServerError("GitOwner", err)
	default:
		ctx.ContextUser = owner
	}
}

// OldNameTarget returns the repository that an old name leads to when the caller may read it, else nil. Git serves it
// in place: a client follows no redirect after the 401.
func OldNameTarget(ctx *context.Context, ownerID int64, name string) (*repo_model.Repository, error) {
	id, err := repo_model.LookupRedirect(ctx, ownerID, name)
	if repo_model.IsErrRedirectNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	target, err := repo_model.GetRepositoryByID(ctx, id)
	if repo_model.IsErrRepoNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if err := target.LoadOwner(ctx); err != nil {
		return nil, err
	}
	readable, err := context.RedirectTargetReadable(ctx.Base, ctx.Doer, target) // slithub: BR-REPO-01-029
	if err != nil || !readable {
		return nil, err
	}
	return target, nil
}
