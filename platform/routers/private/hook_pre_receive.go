// Copyright 2019 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package private

import (
	"context" // slithub: BR-REPO-06-019
	"errors"
	"net/http"
	"os"

	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	slithub_mergequeue_model "gitea.dev/models/slithub/mergequeue" // slithub: BR-CR-05-017
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/log" // slithub: BR-REPO-06-019
	"gitea.dev/modules/private"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/services/agit"
	gitea_context "gitea.dev/services/context"
	pull_service "gitea.dev/services/pull"
	slithub_approval "gitea.dev/services/slithub/approval"         // slithub: BR-REPO-05-030
	slithub_branchrule "gitea.dev/services/slithub/branchrule"     // slithub: BR-REPO-05-016
	slithub_codeowner "gitea.dev/services/slithub/codeowner"       // slithub: BR-REPO-06-019
	slithub_emailprivacy "gitea.dev/services/slithub/emailprivacy" // slithub: BR-COLLAB-05-012
	slithub_forkonly "gitea.dev/services/slithub/forkonly"         // slithub: BR-CR-07-001
	slithub_obs "gitea.dev/services/slithub/obs"                   // slithub: BR-GOV-02-008
	slithub_policy "gitea.dev/services/slithub/policy"             // slithub: BR-ADMIN-03-011
	slithub_pullversion "gitea.dev/services/slithub/pullversion"   // slithub: BR-CR-02-012
	slithub_pushlimit "gitea.dev/services/slithub/pushlimit"       // slithub: BR-PLANS-06-017
	slithub_pushrule "gitea.dev/services/slithub/pushrule"         // slithub: BR-REPO-06-001
	slithub_refname "gitea.dev/services/slithub/refname"           // slithub: BR-REPO-03-004
	slithub_rulesuite "gitea.dev/services/slithub/rulesuite"       // slithub: BR-REPO-05-030
	slithub_secalert "gitea.dev/services/slithub/secalert"         // slithub: BR-IAM-04-003
	slithub_userclass "gitea.dev/services/slithub/userclass"       // slithub: BR-IAM-04-026
)

type preReceiveContext struct {
	*gitea_context.PrivateContext
	env  []string
	opts *private.HookOptions

	// this context should only contain shared variables, mutable variables like "current branch name" shouldn't be put here
	canWriteCodeUnitCached *bool
	canCreatePullRequest   *bool
	protectedTags          []*git_model.ProtectedTag
}

func (ctx *preReceiveContext) canWriteCodeUnit() bool {
	if ctx.canWriteCodeUnitCached == nil {
		ctx.canWriteCodeUnitCached = new(ctx.Repo.Permission.CanWrite(unit.TypeCode))
		if ctx.opts != nil && ctx.opts.IsWiki { // slithub: BR-COLLAB-05-012
			ctx.canWriteCodeUnitCached = new(ctx.Repo.Permission.CanWrite(unit.TypeWiki)) // slithub: BR-COLLAB-05-012 a wiki push needs wiki write, not code write
		} // slithub: BR-COLLAB-05-012
	}
	return *ctx.canWriteCodeUnitCached
}

// canWriteCodeRef returns true if pusher can write to the code ref (branch/tag/commit)
func (ctx *preReceiveContext) canWriteCodeRef(refFullName git.RefName) bool {
	if ctx.canWriteCodeUnit() {
		return true
	}
	if ctx.opts != nil && ctx.opts.IsWiki { // slithub: BR-COLLAB-05-012
		return false // slithub: BR-COLLAB-05-012 a wiki push needs wiki write; code write must not reach the maintainer path
	} // slithub: BR-COLLAB-05-012
	// then check whether if the pusher is a maintainer who can write the PR author's head repo branch
	if !refFullName.IsBranch() {
		return false
	}
	return issues_model.CanMaintainerWriteToBranch(ctx, ctx.Repo.Permission, refFullName.BranchName(), ctx.Doer)
}

// assertCanWriteRef returns true if pusher can write to the code ref, otherwise it responds with 403 Forbidden and returns false
func (ctx *preReceiveContext) assertCanWriteRef(refFullName git.RefName) bool {
	if !ctx.canWriteCodeRef(refFullName) {
		if ctx.Written() {
			return false
		}
		ctx.PrivateUserErrorf(http.StatusForbidden, "User permission denied for writing.")
		return false
	}
	return true
}

// CanCreatePullRequest returns true if pusher can create pull requests
func (ctx *preReceiveContext) CanCreatePullRequest() bool {
	if ctx.canCreatePullRequest == nil {
		ctx.canCreatePullRequest = new(ctx.Repo.Permission.CanRead(unit.TypePullRequests) && !slithub_userclass.ReadOnlyByClass(ctx, ctx.Repo.Repository, ctx.Doer)) // slithub: BR-IAM-04-026
	}
	return *ctx.canCreatePullRequest
}

// AssertCreatePullRequest returns true if can create pull requests
func (ctx *preReceiveContext) AssertCreatePullRequest() bool {
	if !ctx.CanCreatePullRequest() {
		if ctx.Written() {
			return false
		}
		ctx.PrivateUserErrorf(http.StatusForbidden, "User permission denied for creating pull-request.")
		return false
	}
	return true
}

// HookPreReceive checks whether a individual commit is acceptable
func HookPreReceive(ctx *gitea_context.PrivateContext) {
	opts := web.GetForm[*private.HookOptions](ctx)
	// before the permission is loaded, so that a delegated push is judged with the cut right (BR-GOV-02-008) // slithub: BR-GOV-02-008
	if !slithub_obs.TrustDelegate(ctx, opts) { // slithub: BR-GOV-02-008
		ctx.PrivateUserErrorf(http.StatusForbidden, "delegation: the service account of this push could not be verified") // slithub: BR-GOV-02-008
		return                                                                                                            // slithub: BR-GOV-02-008
	} // slithub: BR-GOV-02-008
	if !loadContextDoerPermission(ctx, opts.UserID, opts.UserExtDoerData) {
		return
	}

	ourCtx := &preReceiveContext{
		PrivateContext: ctx,
		env:            generateGitEnv(opts), // Generate git environment for checking commits
		opts:           opts,
	}

	if ctx.Repo.Repository.IsBeingCreated() { // slithub: BR-MIG-01-007
		ctx.PrivateUserErrorf(http.StatusForbidden, "Repository is being created, you could retry after it finished") // slithub: BR-MIG-01-007
		return                                                                                                        // slithub: BR-MIG-01-007
	} // slithub: BR-MIG-01-007
	// Iterate across the provided old commit IDs
	for i := range opts.OldCommitIDs {
		oldCommitID := opts.OldCommitIDs[i]
		newCommitID := opts.NewCommitIDs[i]
		refFullName := opts.RefFullNames[i]

		if msg := slithub_refname.Refusal(opts.IsWiki, oldCommitID, newCommitID, refFullName); msg != "" { // slithub: BR-REPO-03-004
			ctx.PrivateUserErrorf(http.StatusForbidden, "%s", msg) // slithub: BR-REPO-03-004
			return                                                 // slithub: BR-REPO-03-004
		} // slithub: BR-REPO-03-004
		switch {
		case !opts.IsWiki && slithub_mergequeue_model.IsQueueRef(refFullName): // slithub: BR-CR-05-017
			ourCtx.PrivateUserErrorf(http.StatusForbidden, "%s is kept by the merge queue and cannot be pushed", refFullName) // slithub: BR-CR-05-017
		case refFullName.IsBranch():
			preReceiveBranch(ourCtx, oldCommitID, newCommitID, refFullName)
		case refFullName.IsTag():
			preReceiveTag(ourCtx, oldCommitID, newCommitID, refFullName) // slithub: BR-REPO-05-030
		case git.DefaultFeatures().SupportProcReceive && refFullName.IsFor():
			preReceiveFor(ourCtx, refFullName)
		case slithub_pullversion.IsVersionRef(refFullName): // slithub: BR-CR-02-012
			ourCtx.PrivateUserErrorf(http.StatusForbidden, "%s is kept by the platform and cannot be pushed", refFullName) // slithub: BR-CR-02-012
		default:
			ourCtx.assertCanWriteRef(refFullName)
		}
		if ctx.Written() {
			return
		}
		if slithub_pushrule.Refuse(ctx, ourCtx.env, opts.IsWiki, oldCommitID, newCommitID, refFullName, opts.GitPushOptions) { // slithub: BR-REPO-06-001
			return // slithub: BR-REPO-06-001
		} // slithub: BR-REPO-06-001
		if slithub_pushrule.RefuseMerge(ctx, ourCtx.env, oldCommitID, newCommitID, refFullName, refFullName.IsBranch() && isChangeRequestMerge(ctx, opts.PullRequestID, ctx.Repo.Repository.ID, refFullName.BranchName())) { // slithub: BR-REPO-06-009
			return // slithub: BR-REPO-06-009
		} // slithub: BR-REPO-06-009
	}
	if slithub_policy.RefusePush(ctx, opts) { // slithub: BR-ADMIN-03-011
		return // slithub: BR-ADMIN-03-011
	} // slithub: BR-ADMIN-03-011

	if slithub_emailprivacy.RefusePush(ctx, ourCtx.env, opts) { // slithub: BR-COLLAB-05-012
		return // slithub: BR-COLLAB-05-012
	} // slithub: BR-COLLAB-05-012
	if slithub_pushlimit.Respond(ctx, ourCtx.env, opts) { // slithub: BR-PLANS-06-017
		return // slithub: BR-PLANS-06-017
	} // slithub: BR-PLANS-06-017
	slithub_secalert.Detect(ctx, ourCtx.env, opts) // slithub: BR-IAM-04-003
	ctx.PlainText(http.StatusOK, "ok")
}

func preReceiveBranch(ctx *preReceiveContext, oldCommitID, newCommitID string, refFullName git.RefName) {
	branchName := refFullName.BranchName()

	if !ctx.assertCanWriteRef(refFullName) {
		return
	}

	repo := ctx.Repo.Repository
	gitRepo := ctx.Repo.GitRepo
	objectFormat := ctx.Repo.GetObjectFormat()

	defaultBranch := repo.DefaultBranch
	if ctx.opts.IsWiki && repo.DefaultWikiBranch != "" {
		defaultBranch = repo.DefaultWikiBranch
	}
	if branchName == defaultBranch && newCommitID == objectFormat.EmptyObjectID().String() {
		ctx.PrivateUserErrorf(http.StatusForbidden, "Branch %s is the default branch and cannot be deleted", branchName)
		return
	}

	if ctx.opts.IsWiki { // slithub: BR-COLLAB-05-012
		return // slithub: BR-COLLAB-05-012 a wiki has no protected branch rules; the code repository's rules must not match its branches
	} // slithub: BR-COLLAB-05-012
	protectBranch, err := git_model.GetFirstMatchProtectedBranchRule(ctx, repo.ID, branchName)
	if err != nil {
		ctx.PrivateInternalErrorf("Unable to get protected branch: %v", err)
		return
	}

	// Allow pushes to non-protected branches
	if protectBranch == nil {
		return
	}
	protectBranch.Repo = repo
	var suite *slithub_rulesuite.Suite // slithub: BR-REPO-05-016
	if !ctx.opts.IsWiki {              // slithub: BR-REPO-05-030
		suite = slithub_rulesuite.Start(ctx, repo.ID, "branch", protectBranch.ID, protectBranch.RuleName, refFullName, oldCommitID, newCommitID, ctx.Doer, isChangeRequestMerge(ctx, ctx.opts.PullRequestID, repo.ID, branchName), ctx.opts.PullRequestID) // slithub: BR-REPO-05-030
		defer func() {                                                                                                                                                                                                                                     // slithub: BR-REPO-05-016 deferred first, so it runs after Finish
			if suite.MergeBypassed() { // slithub: BR-REPO-05-016
				slithub_branchrule.RecordMergeBypass(ctx, ctx.Doer, repo, protectBranch, refFullName) // slithub: BR-REPO-05-016
			} // slithub: BR-REPO-05-016
		}() // slithub: BR-REPO-05-016
		defer func() { suite.Finish(ctx, ctx.Resp.WrittenStatus(), slithub_approval.Unmet) }() // slithub: BR-REPO-05-030
	} // slithub: BR-REPO-05-030

	// This ref is a protected branch.
	//
	// First of all we need to enforce absolutely:
	//
	// 1. Detect and prevent deletion of the branch
	if newCommitID == objectFormat.EmptyObjectID().String() {
		ctx.PrivateUserErrorf(http.StatusForbidden, "Branch %s is protected from deletion", branchName)
		return
	}

	isForcePush := false

	// 2. Disallow force pushes to protected branches
	if oldCommitID != objectFormat.EmptyObjectID().String() {
		output, _, err := gitcmd.NewCommand("rev-list", "--max-count=1").
			AddDynamicArguments(oldCommitID, "^"+newCommitID).
			WithEnv(ctx.env).WithRepo(repo).RunStdString(ctx)
		if err != nil {
			ctx.PrivateInternalErrorf("Unable to detect force push between %s and %s in %s: %v", oldCommitID, newCommitID, repo.FullName(), err)
			return
		} else if len(output) > 0 {
			if protectBranch.CanForcePush {
				isForcePush = true
			} else {
				ctx.PrivateUserErrorf(http.StatusForbidden, "Branch %s is protected from force push", branchName)
				return
			}
		}
	}

	// 3. Enforce require signed commits
	if protectBranch.RequireSignedCommits {
		err := verifyCommits(ctx, oldCommitID, newCommitID, gitRepo, ctx.env)
		if err != nil {
			errUnverified, ok := errors.AsType[*errUnverifiedCommit](err) // slithub: BR-REPO-06-009 the error is joined by gitcmd
			if !ok {
				ctx.PrivateInternalErrorf("Unable to check commits from %s to %s: %v", oldCommitID, newCommitID, err)
				return
			}
			ctx.PrivateUserErrorf(http.StatusForbidden, "Branch %s is protected from unverified commit %s", branchName, errUnverified.sha)
			return
		}
		sha, err := slithub_pushrule.PartialCommit(ctx, repo, gitRepo, ctx.env, oldCommitID, newCommitID) // slithub: BR-REPO-06-009
		if err != nil {                                                                                   // slithub: BR-REPO-06-009
			log.Error("Unable to evaluate signatures of commits from %s to %s: %v", oldCommitID, newCommitID, err)                      // slithub: BR-REPO-06-009
			ctx.PrivateUserErrorf(http.StatusForbidden, "Branch %s is protected: commit signatures could not be evaluated", branchName) // slithub: BR-REPO-06-009
			return                                                                                                                      // slithub: BR-REPO-06-009
		} else if sha != "" { // slithub: BR-REPO-06-009
			ctx.PrivateUserErrorf(http.StatusForbidden, "Branch %s is protected from partially verified commit %s: its author did not sign it", branchName, sha) // slithub: BR-REPO-06-009
			return                                                                                                                                               // slithub: BR-REPO-06-009
		} // slithub: BR-REPO-06-009
	}

	// slithub: BR-REPO-06-019 only a merge of a change request into its own base branch skips the code-owner refusal (A-346)
	if protectBranch.BlockOnCodeownerReviews && !isChangeRequestMerge(ctx, ctx.opts.PullRequestID, repo.ID, branchName) { // slithub: BR-REPO-06-019
		ownedPath, err := slithub_codeowner.RefusePush(ctx, gitRepo, ctx.env, branchName, oldCommitID, newCommitID) // slithub: BR-REPO-06-019
		if err != nil {                                                                                             // slithub: BR-REPO-06-019
			log.Error("Unable to evaluate code owners for commits from %s to %s: %v", oldCommitID, newCommitID, err)              // slithub: BR-REPO-06-019
			ctx.PrivateUserErrorf(http.StatusForbidden, "Branch %s is protected: code owners could not be evaluated", branchName) // slithub: BR-REPO-06-019
			return                                                                                                                // slithub: BR-REPO-06-019
		} // slithub: BR-REPO-06-019
		if ownedPath != "" { // slithub: BR-REPO-06-019
			ctx.PrivateUserErrorf(http.StatusForbidden, "Branch %s is protected: %s is owned by code owners; open a change request", branchName, ownedPath) // slithub: BR-REPO-06-019
			return                                                                                                                                          // slithub: BR-REPO-06-019
		} // slithub: BR-REPO-06-019
	} // slithub: BR-REPO-06-019
	// Now there are several tests which can be overridden:
	//
	// 4. Check protected file patterns - this is overridable from the UI
	changedProtectedfiles := false
	protectedFilePath := ""

	globs := protectBranch.GetProtectedFilePatterns()
	if len(globs) > 0 {
		_, err := pull_service.CheckFileProtection(ctx, gitRepo, branchName, oldCommitID, newCommitID, globs, 1, ctx.env)
		if err != nil {
			errFilePathProtected, ok := errors.AsType[pull_service.ErrFilePathProtected](err)
			if !ok {
				ctx.PrivateInternalErrorf("Unable to check file protection for commits from %s to %s: %v", oldCommitID, newCommitID, err)
				return
			}

			changedProtectedfiles = true
			protectedFilePath = errFilePathProtected.Path
		}
	}

	// 5. Check if the doer is allowed to push (and force-push if the incoming push is a force-push)
	var canPush bool
	if ctx.opts.UserID == user_model.DeployKeyUserID {
		// This flag is only ever true if protectBranch.CanForcePush is true
		if isForcePush {
			canPush = !changedProtectedfiles && protectBranch.CanPush && (!protectBranch.EnableForcePushAllowlist || protectBranch.ForcePushAllowlistDeployKeys)
		} else {
			canPush = !changedProtectedfiles && protectBranch.CanPush && (!protectBranch.EnableWhitelist || protectBranch.WhitelistDeployKeys)
		}
	} else {
		if isForcePush {
			canPush = !changedProtectedfiles && protectBranch.CanUserForcePush(ctx, ctx.Doer, ctx.Repo.Permission)
		} else {
			canPush = !changedProtectedfiles && protectBranch.CanUserPush(ctx, ctx.Doer, ctx.Repo.Permission)
		}
	}

	if !canPush && !isForcePush && !changedProtectedfiles && ctx.opts.PullRequestID == 0 && ctx.opts.UserID != user_model.DeployKeyUserID && slithub_branchrule.MayBypassPush(ctx, protectBranch, ctx.Doer) { // slithub: BR-REPO-05-016
		if err := slithub_branchrule.RecordBypass(ctx, ctx.Doer, repo, protectBranch, refFullName, "push"); err != nil { // slithub: BR-REPO-05-016
			ctx.PrivateInternalErrorf("Unable to record the bypass of branch rule %d: %v", protectBranch.ID, err) // slithub: BR-REPO-05-016
			return                                                                                                // slithub: BR-REPO-05-016 no record, no bypass
		} // slithub: BR-REPO-05-016
		suite.MarkBypass() // slithub: BR-REPO-05-016
		canPush = true     // slithub: BR-REPO-05-016
	} // slithub: BR-REPO-05-016

	// 6. If we're not allowed to push directly
	if !canPush {
		// Is this is a merge from the UI/API?
		if ctx.opts.PullRequestID == 0 {
			// 6a. If we're not merging from the UI/API then there are two ways we got here:
			//
			// We are changing a protected file, and we're not allowed to do that
			if changedProtectedfiles {
				ctx.PrivateUserErrorf(http.StatusForbidden, "Branch %s is protected from changing file %s", branchName, protectedFilePath)
				return
			}

			// Allow commits that only touch unprotected files
			globs := protectBranch.GetUnprotectedFilePatterns()
			if len(globs) > 0 {
				unprotectedFilesOnly, err := pull_service.CheckUnprotectedFiles(ctx, gitRepo, branchName, oldCommitID, newCommitID, globs, ctx.env)
				if err != nil {
					ctx.PrivateInternalErrorf("Unable to check file protection for commits from %s to %s: %v", oldCommitID, newCommitID, err)
					return
				}
				if unprotectedFilesOnly {
					// Commit only touches unprotected files, this is allowed
					return
				}
			}

			// Or we're simply not able to push to this protected branch
			if isForcePush {
				ctx.PrivateUserErrorf(http.StatusForbidden, "Not allowed to force-push to protected branch %s", branchName)
				return
			}
			ctx.PrivateUserErrorf(http.StatusForbidden, "Not allowed to push to protected branch %s: open a pull request to change it", branchName) // slithub: BR-REPO-05-004
			return
		}
		// 6b. Merge (from UI or API)

		// Get the PR, user and permissions for the user in the repository
		pr, err := issues_model.GetPullRequestByID(ctx, ctx.opts.PullRequestID)
		if err != nil {
			ctx.PrivateInternalErrorf("Unable to get PullRequest %d Error: %v", ctx.opts.PullRequestID, err)
			return
		}

		// Now check if the user is allowed to merge PRs for this repository
		// Note: we can use ctx.perm and ctx.user directly as they will have been loaded above
		allowedMerge, err := pull_service.IsUserAllowedToMerge(ctx, pr, ctx.Repo.Permission, ctx.Doer)
		if err != nil {
			ctx.PrivateInternalErrorf("Error calculating if allowed to merge: %v", err)
			return
		}

		if !allowedMerge {
			ctx.PrivateUserErrorf(http.StatusForbidden, "Not allowed to push to protected branch %s", branchName)
			return
		}

		// If we can bypass branch protection we can ignore status checks, reviews and protected files
		if git_model.CanBypassBranchProtection(ctx, protectBranch, ctx.Doer, ctx.Repo.Permission.IsAdmin()) {
			return
		}

		// Now if we're not an admin - we can't overwrite protected files so fail now
		if changedProtectedfiles {
			ctx.PrivateUserErrorf(http.StatusForbidden, "Branch %s is protected from changing file %s", branchName, protectedFilePath)
			return
		}

		// Check all status checks and reviews are ok
		if err := pull_service.CheckPullBranchProtections(ctx, pr, true); err != nil {
			if errors.Is(err, pull_service.ErrNotReadyToMerge) {
				ctx.PrivateUserErrorf(http.StatusForbidden, "Not allowed to push to protected branch %s and pr #%d is not ready to be merged: %s", branchName, ctx.opts.PullRequestID, err.Error())
				return
			}
			ctx.PrivateInternalErrorf("Unable to get status of pull request %d: %v", ctx.opts.PullRequestID, err)
			return
		}
	}
}

func preReceiveTag(ctx *preReceiveContext, oldCommitID, newCommitID string, refFullName git.RefName) { // slithub: BR-REPO-05-030
	if !ctx.assertCanWriteRef(refFullName) {
		return
	}

	if ctx.opts.IsWiki { // slithub: BR-COLLAB-05-012
		return // slithub: BR-COLLAB-05-012 protected tags belong to the code repository, not its wiki
	} // slithub: BR-COLLAB-05-012
	tagName := refFullName.TagName()

	if ctx.protectedTags == nil {
		var err error
		ctx.protectedTags, err = git_model.GetProtectedTags(ctx, ctx.Repo.Repository.ID)
		if err != nil {
			ctx.PrivateInternalErrorf("Unable to get protected tags: %v", err)
			return
		}
		ctx.protectedTags = util.SliceNilAsEmpty(ctx.protectedTags)
	}

	if suite := slithub_rulesuite.StartTag(ctx, ctx.Repo.Repository.ID, ctx.protectedTags, refFullName, oldCommitID, newCommitID, ctx.opts.UserID); suite != nil { // slithub: BR-REPO-05-030
		defer func() { suite.Finish(ctx, ctx.Resp.WrittenStatus(), nil) }() // slithub: BR-REPO-05-030
	} // slithub: BR-REPO-05-030
	isAllowed, err := git_model.IsUserAllowedToControlTag(ctx, ctx.protectedTags, tagName, ctx.opts.UserID)
	if err != nil {
		ctx.PrivateInternalErrorf("unable to check allowed tags: %v", err)
		return
	}
	if !isAllowed {
		ctx.PrivateUserErrorf(http.StatusForbidden, "Tag %s is protected", tagName)
		return
	}
}

func preReceiveFor(ctx *preReceiveContext, refFullName git.RefName) {
	if !ctx.AssertCreatePullRequest() {
		return
	}

	if ctx.Repo.Repository.IsEmpty {
		ctx.PrivateUserErrorf(http.StatusForbidden, "Can't create pull request for an empty repository.")
		return
	}

	if ctx.opts.IsWiki {
		ctx.PrivateUserErrorf(http.StatusForbidden, "Pull requests are not supported on the wiki.")
		return
	}

	base, topic, err := agit.GetAgitBranchInfo(ctx, ctx.Repo.Repository.ID, refFullName.ForBranchName()) // slithub: BR-CR-07-001
	if err != nil {
		if !errors.Is(err, util.ErrNotExist) {
			ctx.PrivateUserErrorf(http.StatusForbidden, "Unexpected ref: %s", refFullName)
		} else {
			ctx.PrivateInternalErrorf("Unable to get branch info for ref %s: %v", refFullName, err)
		}
		return // slithub: BR-CR-07-001
	} // slithub: BR-CR-07-001
	if ctx.canWriteCodeUnit() { // slithub: BR-CR-07-001
		return // slithub: BR-CR-07-001
	} // slithub: BR-CR-07-001
	if topic == "" { // slithub: BR-CR-07-001
		topic = ctx.opts.GitPushOptions["topic"] // slithub: BR-CR-07-001
	} // slithub: BR-CR-07-001
	if err := slithub_forkonly.CheckPush(ctx, ctx.Repo.Repository.ID, ctx.Doer.Name, base, topic); errors.Is(err, util.ErrPermissionDenied) { // slithub: BR-CR-07-001
		ctx.PrivateUserErrorf(http.StatusForbidden, "%s", err.Error()) // slithub: BR-CR-07-001
	} else if err != nil { // slithub: BR-CR-07-001
		log.Error("Unable to check the fork-only rule for ref %s: %v", refFullName, err)                         // slithub: BR-CR-07-001
		ctx.PrivateUserErrorf(http.StatusForbidden, "%s: branch protection could not be evaluated", refFullName) // slithub: BR-CR-07-001
	} // slithub: BR-CR-07-001
}

func generateGitEnv(opts *private.HookOptions) (env []string) {
	env = os.Environ()
	if opts.GitAlternativeObjectDirectories != "" {
		env = append(env,
			private.GitAlternativeObjectDirectories+"="+opts.GitAlternativeObjectDirectories)
	}
	if opts.GitObjectDirectory != "" {
		env = append(env,
			private.GitObjectDirectory+"="+opts.GitObjectDirectory)
	}
	if opts.GitQuarantinePath != "" {
		env = append(env,
			private.GitQuarantinePath+"="+opts.GitQuarantinePath)
	}
	return env
}

// isChangeRequestMerge reports whether a push is the merge of change request prID into its own base branch. Update branch // slithub: BR-REPO-06-019
// and fork sync carry a change request ID too but push into the head branch, so they are direct pushes. // slithub: BR-REPO-06-019
func isChangeRequestMerge(ctx context.Context, prID, repoID int64, branchName string) bool { // slithub: BR-REPO-06-019
	if prID == 0 { // slithub: BR-REPO-06-019
		return false // slithub: BR-REPO-06-019
	} // slithub: BR-REPO-06-019
	pr, err := issues_model.GetPullRequestByID(ctx, prID) // slithub: BR-REPO-06-019
	if err != nil {                                       // slithub: BR-REPO-06-019
		return false // slithub: BR-REPO-06-019
	} // slithub: BR-REPO-06-019
	return pr.BaseRepoID == repoID && pr.BaseBranch == branchName // slithub: BR-REPO-06-019
} // slithub: BR-REPO-06-019
