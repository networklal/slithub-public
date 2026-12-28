// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actionvar

import (
	"context"

	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	branchrule_model "gitea.dev/models/slithub/branchrule"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/util"
)

// RefExists reports whether ref is the full name of an existing branch or tag (show-ref, no revision syntax).
func RefExists(ctx context.Context, repo *repo_model.Repository, ref git.RefName) bool {
	return (ref.IsBranch() || ref.IsTag()) && git.IsReferenceExist(ctx, repo, ref.String())
}

// CheckRefRun answers whether doer may start a run of chosen code on ref, by dispatch or rerun (contract W18-REPO05b
// D5, BR-REPO-05-018, RV-5):
//   - a nil doer: refused on every ref;
//   - a branch matched by a protection rule other than the untouched default rule: only a user who can push to it or merge into it (canPushOrMerge, the one
//     rule of ProtectedAllowed); the Actions bot and administrators get no exemption;
//   - a tag: only a user allowed to create it under the protected tag rules;
//   - any other ref or an unprotected branch: nil.
//
// A lookup error is returned (fail closed).
func CheckRefRun(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, ref git.RefName) error {
	if doer == nil {
		return refusal(ref)
	}
	switch {
	case ref.IsBranch():
		rule, err := branchrule_model.GuardedRule(ctx, repo.ID, ref.BranchName()) // slithub: BR-REPO-05-001 (R-26)
		if err != nil {
			return err
		}
		if rule == nil {
			return nil
		}
		ok, err := canPushOrMerge(ctx, repo, rule, doer.ID)
		if err != nil {
			return err
		}
		if !ok {
			return refusal(ref)
		}
	case ref.IsTag():
		tags, err := git_model.GetProtectedTags(ctx, repo.ID)
		if err != nil {
			return err
		}
		ok, err := git_model.IsUserAllowedToControlTag(ctx, tags, ref.TagName(), doer.ID)
		if err != nil {
			return err
		}
		if !ok {
			return refusal(ref)
		}
	}
	return nil
}

func refusal(ref git.RefName) error {
	return util.ErrorWrapTranslatable(
		util.NewPermissionDeniedErrorf("%s: rule protected_ref_run: only users who can push to or merge into a protected branch, or create a protected tag, may run pipelines on it", ref.ShortName()),
		"slithub.actions.protected_ref_run", ref.ShortName())
}
