// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"

	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/session"
)

// RefuseTransfer answers the SSO refusal of a repository transfer (BR-IAM-03-008, contract X17 4.2). A start
// (newOwner set) may move the repository at once, so it is a creation in newOwner (RefuseCreate). An accept (newOwner
// nil) moves the repository into the recipient of the pending transfer: Refuse for a doer who may accept; no pending
// transfer or a doer who may not accept answers nil, so the upstream answer follows. A lookup error refuses.
func RefuseTransfer(ctx context.Context, data map[string]any, sess session.RawStore, doer *user_model.User, repo *repo_model.Repository, newOwner *user_model.User) *Refusal {
	if newOwner != nil {
		return RefuseCreate(ctx, data, sess, doer, newOwner)
	}
	t, err := repo_model.GetPendingRepositoryTransfer(ctx, repo)
	if err != nil {
		if repo_model.IsErrNoPendingTransfer(err) {
			return nil
		}
		log.Error("ssoenforce pending transfer of repository %d: %v", repo.ID, err)
		return refusal(ctx, repo.OwnerID)
	}
	if !t.CanUserAcceptOrRejectTransfer(ctx, doer) { // it loads the recipient
		return nil
	}
	return RefuseCreate(ctx, data, sess, doer, t.Recipient) // a user recipient passes, as at the start
}
