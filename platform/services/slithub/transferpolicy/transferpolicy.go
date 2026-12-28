// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package transferpolicy is the destination policy of a repository transfer, shared by the start and the accept on the
// web and the API: SSO enforcement first (BR-IAM-03-008), then Rule 4 of the shares (BR-ORG-02-027); contract X17 4.2
// and X17h section 1. It lives beside invite and ssoenforce because services/repository cannot import them (invite
// imports services/repository); the routers bind it to the request and pass it to repo_service.AcceptTransferOwnership.
package transferpolicy

import (
	"context"

	repo_model "gitea.dev/models/repo"
	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility" // slithub: BR-REPO-01-029
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	repo_service "gitea.dev/services/repository"
	slithub_invite "gitea.dev/services/slithub/invite"
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"
)

// Refusal is a refused destination: SSO set for an SSO refusal, else Share holds the error of the share rule (a
// refusal of Rule 4, or a failed read, which the router answers as a server error).
type Refusal struct {
	SSO   *slithub_ssoenforce.Refusal
	Share error
}

func (r *Refusal) Error() string {
	if r.SSO != nil {
		return r.SSO.Message
	}
	return r.Share.Error()
}

// Check answers nil when doer may move repo into owner and the Refusal otherwise. data and sess are the request's
// (its token credential and SSO session); the API has no session.
func Check(ctx context.Context, data map[string]any, sess session.RawStore, doer *user_model.User, repo *repo_model.Repository, owner *user_model.User) error {
	if r := slithub_ssoenforce.RefuseCreate(ctx, data, sess, doer, owner); r != nil {
		return &Refusal{SSO: r}
	}
	if err := slithub_invite.CheckTransfer(ctx, doer, repo, owner); err != nil {
		return &Refusal{Share: err}
	}
	if owner.IsOrganization() { // slithub: BR-REPO-01-029: a group's ceiling binds a transfer into it
		if err := checkCeiling(ctx, repo, owner); err != nil { // slithub: BR-REPO-01-029
			return &Refusal{Share: err} // slithub: BR-REPO-01-029
		} // slithub: BR-REPO-01-029
	} // slithub: BR-REPO-01-029
	return nil
}

// checkCeiling refuses (T1) a repository whose effective level is above the ceiling of owner. // slithub: BR-REPO-01-029
func checkCeiling(ctx context.Context, repo *repo_model.Repository, owner *user_model.User) error { // slithub: BR-REPO-01-029
	if err := repo.LoadOwner(ctx); err != nil { // slithub: BR-REPO-01-029
		return err // slithub: BR-REPO-01-029
	} // slithub: BR-REPO-01-029
	level, err := slithub_repovisibility_model.Of(ctx, repo.ID, repo.IsPrivate, repo.Owner.Visibility) // slithub: BR-REPO-01-029
	if err != nil {                                                                                    // slithub: BR-REPO-01-029
		return err // slithub: BR-REPO-01-029
	} // slithub: BR-REPO-01-029
	return slithub_repovisibility_model.CeilingError(owner, level) // slithub: BR-REPO-01-029
} // slithub: BR-REPO-01-029

// Accept binds Check to the request for repo_service.AcceptTransferOwnership, which calls it with the recipient of
// the pending transfer it holds under the repository lock, before any write.
func Accept(data map[string]any, sess session.RawStore, doer *user_model.User, repo *repo_model.Repository) repo_service.AcceptCheck {
	return func(ctx context.Context, recipient *user_model.User) error {
		return Check(ctx, data, sess, doer, repo, recipient)
	}
}
