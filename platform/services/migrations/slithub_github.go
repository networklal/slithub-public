// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Reads the collaborators and the branch protection of a GitHub-family source and converts them; permission checks and
// writes are in services/slithub/migimport (contract W18-MIG01b D2).

package migrations // slithub: BR-MIG-01-007

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"gitea.dev/modules/log"
	base "gitea.dev/modules/migration"
	slithub_migimport "gitea.dev/services/slithub/migimport"
	slithub_placeholder "gitea.dev/services/slithub/placeholder"

	"github.com/google/go-github/v92/github"
)

// slithubMaxProtected bounds the detail requests; the branches after it get the strict rule.
const slithubMaxProtected = 1000

// slithubMaxListed stops a source whose lists never end (A-50): every entry becomes a rule or an account.
const slithubMaxListed = 10000

// slithubMaxContextBytes bounds the required checks of one rule (A-50): they are stored in the rule and its audit events.
const slithubMaxContextBytes = 65536

// slithubGithubRefused reports a source that does not let the importer read something. A rate limit also answers 403
// but is no refusal.
func slithubGithubRefused(resp *github.Response, err error) bool {
	var secondary *github.AbuseRateLimitError
	if err == nil || IsRateLimitError(err) || errors.As(err, &secondary) || resp == nil || resp.Response == nil {
		return false
	}
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusMethodNotAllowed:
		return true
	}
	return false
}

// slithubMembers lists the direct collaborators; nil when the source refuses the list.
func (g *GithubDownloaderV3) slithubMembers(ctx context.Context) ([]slithub_placeholder.Member, error) {
	var members []slithub_placeholder.Member
	read := 0
	for page := 1; ; page++ {
		g.waitAndPickClient(ctx)
		users, resp, err := g.getClient().Repositories.ListCollaborators(ctx, g.repoOwner, g.repoName,
			&github.ListCollaboratorsOptions{Affiliation: "direct", ListOptions: github.ListOptions{Page: page, PerPage: g.maxPerPage}})
		if resp != nil && (err == nil || resp.Rate.Limit > 0) { // a refused answer counts against the rate too
			g.setRate(&resp.Rate)
		}
		if slithubGithubRefused(resp, err) {
			log.Info("The source does not list its collaborators: no memberships are imported")
			return nil, nil
		} else if err != nil {
			return nil, fmt.Errorf("the collaborators of the source could not be read: %w", err)
		}
		if read += len(users); read > slithubMaxListed {
			return nil, fmt.Errorf("the source lists more than %d collaborators", slithubMaxListed)
		}
		for _, u := range users {
			if strings.EqualFold(u.GetLogin(), g.repoOwner) { // the owner is the namespace, not a member
				continue
			}
			p, role := u.GetPermissions(), ""
			switch {
			case p.GetAdmin() || p.GetMaintain():
				role = "admin"
			case p.GetPush():
				role = "write"
			case p.GetTriage() || p.GetPull():
				role = "read"
			}
			members = append(members, slithub_placeholder.Member{SourceID: u.GetID(), Username: u.GetLogin(), Permission: role})
		}
		if len(users) < g.maxPerPage {
			return members, nil
		}
	}
}

// slithubGithubMemberships records every collaborator on its placeholder. The base sign-in link is not used: it matches
// a numeric ID of any host. Only a completed reassignment for this source host gives a role.
func (g *GiteaLocalUploader) slithubGithubMemberships(ctx context.Context, source *GithubDownloaderV3, mapper *slithub_placeholder.Mapper) error {
	members, err := source.slithubMembers(ctx)
	if err != nil {
		return err
	}
	members = slithubMergeMembers(members)
	if err := mapper.RecordMembers(ctx, g.repo.ID, members); err != nil {
		return err
	}
	for _, m := range members {
		userID, err := mapper.UserID(ctx, m.SourceID, m.Username)
		if err != nil {
			return err
		}
		if err := g.slithubApplyMember(ctx, userID, m.Permission); err != nil {
			return err
		}
	}
	return nil
}

// slithubProtection lists the protected branches and reads the protection of each.
func (g *GithubDownloaderV3) slithubProtection(ctx context.Context, repoID int64) ([]slithub_migimport.SourceProtection, error) {
	var branches []string
	protected := true
	for page := 1; ; page++ {
		g.waitAndPickClient(ctx)
		list, resp, err := g.getClient().Repositories.ListBranches(ctx, g.repoOwner, g.repoName,
			&github.BranchListOptions{Protected: &protected, ListOptions: github.ListOptions{Page: page, PerPage: g.maxPerPage}})
		if err != nil {
			return nil, fmt.Errorf("the protected branches of the source could not be listed: %w", err)
		}
		g.setRate(&resp.Rate)
		for _, b := range list {
			branches = append(branches, b.GetName())
		}
		if len(branches) > slithubMaxListed {
			return nil, fmt.Errorf("the source lists more than %d protected branches", slithubMaxListed)
		}
		if len(list) < g.maxPerPage {
			break
		}
	}

	out := make([]slithub_migimport.SourceProtection, 0, len(branches))
	listed := 0 // restriction users over all rules
	for i, branch := range branches {
		s := slithub_migimport.SourceProtection{Branch: branch, Unreadable: true}
		if i >= slithubMaxProtected {
			log.Info("Repository %d: more than %d protected branches, %q gets the strict rule", repoID, slithubMaxProtected, branch)
			out = append(out, s)
			continue
		}
		g.waitAndPickClient(ctx)
		p, resp, err := g.getClient().Repositories.GetBranchProtection(ctx, g.repoOwner, g.repoName, branch)
		if resp != nil && (err == nil || resp.Rate.Limit > 0) { // without rate headers the zero values would stall the next call
			g.setRate(&resp.Rate)
		}
		if slithubGithubRefused(resp, err) {
			log.Info("Repository %d: the source does not give the protection of %q, it gets the strict rule", repoID, branch)
			out = append(out, s)
			continue
		} else if err != nil {
			return nil, fmt.Errorf("the protection of branch %q could not be read: %w", branch, err)
		}
		s.Unreadable = false
		if r := p.RequiredPullRequestReviews; r != nil {
			if r.RequiredApprovingReviewCount < 0 {
				return nil, fmt.Errorf("the protection of branch %q has a negative number of approvals", branch)
			}
			s.Reviews, s.Approvals = true, int64(r.RequiredApprovingReviewCount)
			s.DismissStale, s.CodeOwners = r.DismissStaleReviews, r.RequireCodeOwnerReviews
		}
		if c := p.RequiredStatusChecks; c != nil {
			s.Checks, s.UpToDate = true, c.Strict
			if c.Contexts != nil {
				s.Contexts = *c.Contexts
			}
			if len(s.Contexts) == 0 && c.Checks != nil {
				for _, check := range *c.Checks {
					s.Contexts = append(s.Contexts, check.Context)
				}
			}
			size := 0
			for _, c := range s.Contexts {
				size += len(c) + 1
			}
			if size > slithubMaxContextBytes {
				return nil, fmt.Errorf("the protection of branch %q lists too many required checks", branch)
			}
		}
		if r := p.Restrictions; r != nil {
			s.Restricted = true
			if listed += len(r.Users); listed > slithubMaxListed { // every listed user may become an account
				return nil, fmt.Errorf("the source lists more than %d restriction users", slithubMaxListed)
			}
			for _, u := range r.Users {
				s.Users = append(s.Users, slithub_migimport.SourceUser{ID: u.GetID(), Login: u.GetLogin()})
			}
		}
		s.ForcePush = p.AllowForcePushes != nil && p.AllowForcePushes.Enabled
		s.Signatures = p.RequiredSignatures != nil && p.RequiredSignatures.GetEnabled()
		s.BindAdmins = p.EnforceAdmins != nil && p.EnforceAdmins.Enabled
		s.Locked = p.LockBranch != nil && p.LockBranch.GetEnabled()
		out = append(out, s)
	}
	return out, nil
}

// slithubGithubProtection imports the branch protection with empty user lists and returns it for the second step.
func slithubGithubProtection(ctx context.Context, downloader base.Downloader, uploader base.Uploader) ([]slithub_migimport.SourceProtection, error) {
	if retry, ok := downloader.(*base.RetryDownloader); ok {
		downloader = retry.Downloader
	}
	source, isGithub := downloader.(*GithubDownloaderV3)
	g, isLocal := uploader.(*GiteaLocalUploader)
	if !isGithub || !isLocal || g.repo.IsMirror {
		return nil, nil
	}
	rules, err := source.slithubProtection(ctx, g.repo.ID)
	if err != nil || len(rules) == 0 {
		return nil, err
	}
	return rules, slithub_migimport.ImportProtection(ctx, g.doer, g.repo, rules)
}

// slithubGithubProtectionUsers fills the restriction lists once the memberships exist: only a user with a completed
// reassignment is listed. Without a mapper (personal namespace) the lists stay empty.
func slithubGithubProtectionUsers(ctx context.Context, uploader base.Uploader, rules []slithub_migimport.SourceProtection) error {
	g, ok := uploader.(*GiteaLocalUploader)
	if !ok || len(rules) == 0 || g.slithubPH == nil {
		return nil
	}
	found := false
	for i := range rules {
		if !rules[i].Restricted || rules[i].Locked {
			continue
		}
		for _, source := range rules[i].Users {
			userID, err := g.slithubPH.UserID(ctx, source.ID, source.Login)
			if err != nil {
				return err
			}
			user, err := g.slithubRealUser(ctx, userID)
			if err != nil {
				return err
			}
			if user != nil {
				rules[i].UserIDs, found = append(rules[i].UserIDs, user.ID), true
			}
		}
	}
	if !found {
		return nil
	}
	return slithub_migimport.ImportProtectionUsers(ctx, g.doer, g.repo, rules)
}
