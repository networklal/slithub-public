// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce // slithub: BR-REPO-01-041

import (
	"context"

	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/modules/log"
)

// RefuseHeadRepo reports whether r may not write to head, the source repository of a change request: a route gates
// only the target repository, so head's pending deletion, IP allow list, single sign-on, token restriction
// and token policy are checked here.
// r.OwnerID is taken from head. Any lookup error refuses.
func RefuseHeadRepo(ctx context.Context, head *repo_model.Repository, r Request) bool {
	pending, err := slithub_repodeletion_model.IsPending(ctx, head.ID)
	if err != nil {
		log.Error("ssoenforce.RefuseHeadRepo %d: %v", head.ID, err)
		return true
	}
	if code, _ := tokenscope.RepoRefusal(ctx, r.Data, r.Doer, head.OwnerID, head.ID, head.IsPrivate, false); code != 0 {
		return true
	}
	r.OwnerID = head.OwnerID
	return pending || Refuse(ctx, r) != nil
}
