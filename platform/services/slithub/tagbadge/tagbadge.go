// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package tagbadge verifies the signatures of the listed tags (BR-REPO-06-021, contract W18-REPO06b D10).
package tagbadge

import (
	"context"

	asymkey_model "gitea.dev/models/asymkey"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/log"
	asymkey_service "gitea.dev/services/asymkey"
	slithub_tagsig "gitea.dev/services/slithub/tagsig"
)

// Load returns, by tag name, the verification of the tag object's own signature. A lightweight tag has no signature;
// the tagged commit's is never shown as the tag's. A tag that cannot be judged gets no entry, so no badge.
func Load(ctx context.Context, repo *repo_model.Repository, gitRepo *git.Repository, releases []*repo_model.Release) map[string]*asymkey_model.CommitVerification {
	out := map[string]*asymkey_model.CommitVerification{}
	if gitRepo == nil { // empty repository
		return out
	}
	for _, release := range releases {
		tag, err := gitRepo.GetTag(ctx, release.TagName)
		if err != nil {
			// a draft release has no tag yet: "git show-ref" then exits with 1
			if !git.IsErrNotExist(err) && !gitcmd.IsErrorExitCode(err, 1) {
				log.Error("tagbadge: tag %q of repository %d: %v", release.TagName, repo.ID, err)
			}
			continue
		}
		if tag.Type != string(git.ObjectTag) {
			out[release.TagName] = &asymkey_model.CommitVerification{Reason: asymkey_model.VerificationReasonCommitNotSigned}
			continue
		}
		v := asymkey_service.ParseCommitWithSignature(ctx, slithub_tagsig.AsCommit(tag))
		if err := asymkey_model.CalculateTrustStatus(v, repo.GetTrustModel(), func(u *user_model.User) (bool, error) {
			return repo_model.HasAccessToRepoCodeUnit(ctx, repo, u.ID)
		}, nil); err != nil {
			log.Error("tagbadge: trust of tag %q of repository %d: %v", release.TagName, repo.ID, err)
			continue
		}
		out[release.TagName] = v
	}
	return out
}
