// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/modules/log"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/util"
	gitea_context "gitea.dev/services/context"
	slithub_invite "gitea.dev/services/slithub/invite"
	slithub_repovisibility "gitea.dev/services/slithub/repovisibility" // slithub: BR-REPO-01-030
)

// pushVisibilityUnreadable is the output line when the repository policy cannot be read (fail closed, contract X10a).
const pushVisibilityUnreadable = "visibility: the repository policy could not be read; the visibility was not changed"

// PushVisibility applies repos.visibility_change to the push option repo.private (BR-ORG-03-004 #1): a change the
// policy refuses is dropped and its reason added to the post-receive output; the push itself is not refused.
func PushVisibility(ctx *gitea_context.PrivateContext, repo *repo_model.Repository, opt optional.Option[bool]) optional.Option[bool] {
	if !opt.Has() || opt.Value() == repo.IsPrivate {
		return opt
	}
	err := repo.LoadOwner(ctx) // slithub: BR-REPO-01-030
	if err == nil {            // slithub: BR-REPO-01-030
		// every rule of a level change, the owner-only policy and the shares (BR-ORG-02-027 Rule 4) included
		err = slithub_repovisibility.Check(ctx, ctx.Doer, repo, slithub_repovisibility.FromPrivateFlag(repo.Owner, opt.Value())) // slithub: BR-REPO-01-030
	} // slithub: BR-REPO-01-030
	if err == nil {
		return opt
	}
	line := err.Error()
	_, isShare := slithub_invite.AsError(err)
	if !isShare && !errors.Is(err, util.ErrPermissionDenied) && !errors.Is(err, util.ErrUnprocessableContent) { // slithub: BR-REPO-01-030
		log.Error("slithub push option repo.private on %s: %v", repo.FullName(), err)
		line = pushVisibilityUnreadable
	}
	out, _ := ctx.Data[postReceiveOutputKey].([]string)
	ctx.Data[postReceiveOutputKey] = append(out, line)
	return optional.None[bool]()
}
