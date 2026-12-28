// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package emailprivacy

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"strings"

	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/private"
	"gitea.dev/modules/util"
	gitea_context "gitea.dev/services/context"
)

// maxLogLine is the longest "commit, author address, committer address" line read (A-50 robustness constant, LR-94).
const maxLogLine = 1 << 20

// RefusePush writes 403 with the explanation when a new commit of the push carries one of the pusher's own addresses
// and the pusher hides the email and switched the block on; 500 on an error (fail closed). It returns true when it
// wrote (D7, D8).
func RefusePush(ctx *gitea_context.PrivateContext, env []string, opts *private.HookOptions) bool {
	status, msg := refuse(ctx, ctx.Repo.Repository, env, opts)
	switch status {
	case 0:
		return false
	case http.StatusForbidden:
		ctx.PrivateUserErrorf(status, "%s", msg)
	default:
		ctx.PrivateInternalErrorf("private email check: %s", msg)
	}
	return true
}

// refuse is RefusePush without the response: status 0 passes, 403 refuses with the text, 500 is an error.
func refuse(ctx context.Context, repo *repo_model.Repository, env []string, opts *private.HookOptions) (int, string) {
	// a push the server makes for a change request, the Actions bot and a deploy key are not the user's own push
	if opts.PullRequestID != 0 || opts.UserID <= 0 {
		return 0, ""
	}
	doer, err := user_model.GetUserByID(ctx, opts.UserID)
	if user_model.IsErrUserNotExist(err) {
		return 0, ""
	} else if err != nil {
		return http.StatusInternalServerError, err.Error()
	}
	if !doer.KeepEmailPrivate {
		return 0, ""
	}
	on, err := PushBlock(ctx, doer.ID)
	if err != nil {
		return http.StatusInternalServerError, err.Error()
	}
	if !on {
		return 0, ""
	}
	own, err := Addresses(ctx, doer) // slithub: BR-MIG-04-005
	if err != nil {
		return http.StatusInternalServerError, err.Error()
	}
	gitRepo := util.Iif(opts.IsWiki, repo.WikiStorageRepo(), repo.CodeStorageRepo())
	var tips []string
	for _, newID := range opts.NewCommitIDs {
		if strings.Trim(newID, "0") == "" {
			continue
		}
		typ, _, err := gitcmd.NewCommand("cat-file", "-t").AddDynamicArguments(newID + "^{}").WithRepo(gitRepo).WithEnv(env).RunStdString(ctx)
		if err != nil {
			return http.StatusInternalServerError, fmt.Sprintf("cat-file: %v", err)
		}
		if strings.TrimSpace(typ) != "commit" { // a tag of a tree or a blob carries no commit
			continue
		}
		if !opts.IsWiki {
			inBase, err := inBase(ctx, repo, newID)
			if err != nil {
				return http.StatusInternalServerError, err.Error()
			}
			if inBase {
				continue
			}
		}
		tips = append(tips, newID)
	}
	if len(tips) == 0 {
		return 0, ""
	}
	// one walk over all new tips, so that refs sharing new history (mirror, tags) walk it once
	cmd := gitcmd.NewCommand("log", "--format=%H%x00%ae%x00%ce").AddDynamicArguments(tips...).AddArguments("--not", "--all")
	stdout, stdoutClose := cmd.MakeStdoutPipe()
	defer stdoutClose()
	var sha, role string
	err = cmd.WithRepo(gitRepo).WithEnv(env).WithPipelineFunc(func(c gitcmd.Context) error {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(nil, maxLogLine)
		for sc.Scan() {
			f := strings.Split(sc.Text(), "\x00")
			if len(f) != 3 {
				continue
			}
			switch {
			case own[strings.ToLower(f[1])]:
				role = "author"
			case own[strings.ToLower(f[2])]:
				role = "committer"
			default:
				continue
			}
			sha = f[0]
			return c.CancelPipeline(nil)
		}
		return sc.Err() // a longer line is an error: the push is refused
	}).RunWithStderr(ctx)
	if err != nil {
		return http.StatusInternalServerError, fmt.Sprintf("log: %v", err)
	}
	if role != "" {
		return http.StatusForbidden, fmt.Sprintf("Push refused: commit %s carries a private email address of your account as its %s. Commit with your private commit address %s, or turn off \"Block pushes that expose my private email address\" in your profile settings.", sha, role, doer.GetPlaceholderEmail())
	}
	return 0, ""
}

// Addresses is the lower-cased set of the private addresses of u, activated or not. // slithub: BR-MIG-04-005
func Addresses(ctx context.Context, u *user_model.User) (map[string]bool, error) {
	emails, err := user_model.GetEmailAddresses(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	own := map[string]bool{strings.ToLower(u.Email): true}
	for _, e := range emails {
		own[strings.ToLower(e.Email)] = true
	}
	delete(own, strings.ToLower(u.GetPlaceholderEmail())) // slithub: BR-COLLAB-05-012 the user's own noreply address is the one to commit with, never private
	return own, nil
}

// inBase reports whether newID already exists in the base repository of a fork: such a commit is published there
// already (D8 step 3.2). A base that is gone, or a failed cat-file, means "not in the base".
func inBase(ctx context.Context, repo *repo_model.Repository, newID string) (bool, error) {
	if !repo.IsFork || repo.ForkID == 0 {
		return false, nil
	}
	base, err := repo_model.GetRepositoryByID(ctx, repo.ForkID)
	if repo_model.IsErrRepoNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	_, _, runErr := gitcmd.NewCommand("cat-file", "-e").AddDynamicArguments(newID + "^{commit}").WithRepo(base.CodeStorageRepo()).RunStdString(ctx)
	return runErr == nil, nil
}
