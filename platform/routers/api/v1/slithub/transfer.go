// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/context"
	repo_service "gitea.dev/services/repository"
	slithub_repopolicy "gitea.dev/services/slithub/repopolicy"
	slithub_transferpolicy "gitea.dev/services/slithub/transferpolicy"
)

// RefuseTransfer writes the refusal of a repository transfer start and returns true: the destination policy of
// slithub_transferpolicy (BR-IAM-03-008, BR-ORG-02-027); contract X17 4.2.
func RefuseTransfer(ctx *context.APIContext, repo *repo_model.Repository, newOwner *user_model.User) bool {
	return TransferRefused(ctx, slithub_transferpolicy.Check(ctx, ctx.Data, nil, ctx.Doer, repo, newOwner))
}

// TransferAcceptCheck binds the destination policy to this request (data and token; the API has no session) for
// repo_service.AcceptTransferOwnership, which applies it to the recipient of the locked transfer (X17h section 1).
func TransferAcceptCheck(ctx *context.APIContext, repo *repo_model.Repository) repo_service.AcceptCheck {
	return slithub_transferpolicy.Accept(ctx.Data, nil, ctx.Doer, repo)
}

// TransferRefused writes the answer of a slithub_transferpolicy.Refusal and returns true; false for any other error,
// which the caller answers as before.
func TransferRefused(ctx *context.APIContext, err error) bool {
	var lapsed *slithub_repopolicy.TransferLapsedError
	if errors.As(err, &lapsed) {
		ctx.APIError(http.StatusNotFound, lapsed.Error())
		return true
	}
	var r *slithub_transferpolicy.Refusal
	if !errors.As(err, &r) {
		return false
	}
	if r.SSO != nil {
		ctx.APIError(r.SSO.Code, r.SSO.Message)
	} else {
		ctx.APIErrorAuto(r.Share)
	}
	return true
}
