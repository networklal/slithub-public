// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule

import (
	"context"
	"errors"
	"strings"

	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	asymkey_service "gitea.dev/services/asymkey"
)

// A test replaces these.
var (
	verifyCommit = asymkey_service.ParseCommitWithSignature
	userByEmail  = user_model.GetUserByEmail
)

// errAuthorLookup is what a failed author lookup answers: the database text stays in the log.
var errAuthorLookup = errors.New("the author of a signed commit could not be looked up")

// signatureRefusal judges one commit of a signed-commit rule; key is "" when it passes. With rejectPartial a
// commit signed by another account than its author is refused too (vigilant mode). Instance keys sign with
// account ID 0 and are never partial. // slithub: BR-REPO-06-009
func signatureRefusal(ctx context.Context, commit *git.Commit, rejectPartial bool) (key, reason string, err error) { // slithub: BR-REPO-06-009
	v := verifyCommit(ctx, commit)
	if !v.Verified {
		return registry.KeyPushRequireSignedCommits, "commit is not signed with a verified key", nil
	}
	if !rejectPartial || (v.SigningUser != nil && v.SigningUser.ID == 0) {
		return "", "", nil
	}
	author, err := userByEmail(ctx, commit.Author.Email)
	if user_model.IsErrUserNotExist(err) {
		return "", "", nil // no account whose consent is missing
	} else if err != nil {
		log.Error("push rules: look up the author of commit %s: %v", commit.ID, err)
		return "", "", errAuthorLookup
	}
	if v.SigningUser == nil || v.SigningUser.ID != author.ID {
		return registry.KeyPushRejectPartialSignatures, "commit is only partially verified: its author is another account that did not sign it", nil
	}
	return "", "", nil
}

// PartialCommit is the vigilant mode of the branch-protection signed-commit rule: the first partially verified
// commit among those the hook verified, "" when there is none or the switch is off. // slithub: BR-REPO-06-009
func PartialCommit(ctx context.Context, repo *repo_model.Repository, gitRepo *git.Repository, env []string, oldID, newID string) (string, error) { // slithub: BR-REPO-06-009
	rules, _, _, err := Load(ctx, repo)
	if err != nil || !rules.RejectPartialSignatures {
		return "", err
	}
	cmd := gitcmd.NewCommand("rev-list")
	if strings.Trim(oldID, "0") == "" { // the same listings as verifyCommits of the hook
		cmd.AddDynamicArguments(newID).AddArguments("--not", "--all")
	} else {
		cmd.AddDynamicArguments(oldID + "..." + newID)
	}
	c := &compiled{gitRepo: gitRepo, env: env}
	out, err := c.git(ctx, cmd)
	if err != nil {
		return "", err
	}
	for _, sha := range strings.Fields(string(out)) {
		commit, err := c.readCommit(ctx, sha)
		if err != nil {
			return "", err
		}
		key, _, err := signatureRefusal(ctx, commit, true)
		if err != nil {
			return "", err
		}
		if key == registry.KeyPushRejectPartialSignatures {
			return sha, nil
		}
	}
	return "", nil
}
