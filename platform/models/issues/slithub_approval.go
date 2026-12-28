// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issues // slithub: BR-CR-04-017

import (
	"context"
	"strings"

	git_model "gitea.dev/models/git"
	access_model "gitea.dev/models/perm/access"
	slithub_approval_model "gitea.dev/models/slithub/approval"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
)

// SlithubContentChanged reports whether head changes what was approved at the commit approved; services/pull sets it.
// Nil counts as changed.
var SlithubContentChanged func(ctx context.Context, pr *PullRequest, approved, head string) bool

// CountingApprovals returns those of reviews that count for the head of pr (BR-CR-04-020, BR-CR-04-007 Rule 2):
// not dismissed, not the author's while that is prevented, not stale where stale ones are dropped and, for an open
// change request, given by a person who still reads it and, where stale ones are dropped, for the content of
// refs/pull/N/head. An unreadable head counts none. It sets Reviewer on the reviews of an open change request.
func CountingApprovals(ctx context.Context, pb *git_model.ProtectedBranch, pr *PullRequest, reviews []*Review) (ReviewList, error) {
	var res ReviewList
	for _, r := range reviews {
		if r.Type == ReviewTypeApprove && !r.Dismissed {
			res = append(res, r)
		}
	}
	if len(res) == 0 {
		return res, nil
	}
	if err := pr.LoadIssue(ctx); err != nil {
		return nil, err
	}
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return nil, err
	}
	preventAuthor := pr.Issue.PosterID > 0 && slithub_approval_model.PreventAuthor(ctx, pr.BaseRepo)
	judge := (pb != nil && pb.IgnoreStaleApprovals) || slithub_approval_model.DismissOnPush(ctx, pr.BaseRepo, pb)
	keep := func(list ReviewList, ok func(*Review) bool) ReviewList {
		var out ReviewList
		for _, r := range list {
			if ok(r) {
				out = append(out, r)
			}
		}
		return out
	}
	res = keep(res, func(r *Review) bool {
		return (!preventAuthor || r.ReviewerID != pr.Issue.PosterID) && (!judge || !r.Stale)
	})
	if pr.HasMerged || pr.Issue.IsClosed {
		return res, nil // no head to merge: the stored state stays
	}

	type person struct {
		user *user_model.User
		may  bool
	}
	people := map[int64]person{}
	var open ReviewList
	for _, r := range res {
		p, ok := people[r.ReviewerID]
		if !ok {
			_, u, err := user_model.GetPossibleUserByID(ctx, r.ReviewerID) // a deleted one is the inactive ghost
			if err != nil {
				return nil, err
			}
			p.user = u
			if u.IsActive && !u.ProhibitLogin {
				perm, err := access_model.GetIndividualUserRepoPermission(ctx, pr.BaseRepo, u)
				if err != nil {
					return nil, err
				}
				p.may = perm.CanRead(unit.TypePullRequests)
			}
			people[r.ReviewerID] = p
		}
		if p.may {
			r.Reviewer = p.user
			open = append(open, r)
		}
	}
	if !judge || len(open) == 0 {
		return open, nil
	}

	// a one-off process: a repository kept in the request context would hold one Git process per repository of a search
	head, err := git.GetFullCommitID(ctx, pr.BaseRepo, pr.GetGitHeadRefName())
	if err != nil {
		log.Error("CountingApprovals: read the head of %-v: %v", pr, err)
		return nil, nil
	}
	length := git.ObjectFormatFromName(pr.BaseRepo.ObjectFormatName).FullLength()
	changed := map[string]bool{}
	return keep(open, func(r *Review) bool {
		if r.CommitID == head {
			return true
		}
		c, ok := changed[r.CommitID]
		if !ok {
			// only a full object ID goes to Git: the client wrote this field, and a name such as a ref resolves to the head
			c = len(r.CommitID) != length || strings.Trim(r.CommitID, "0123456789abcdef") != "" ||
				SlithubContentChanged == nil || SlithubContentChanged(ctx, pr, r.CommitID, head)
			changed[r.CommitID] = c
		}
		return !c
	}), nil
}

// GrantedApprovals is the number of people whose official approval counts; for an open change request under a rule
// only those who are still official.
func GrantedApprovals(ctx context.Context, pb *git_model.ProtectedBranch, pr *PullRequest, reviews []*Review) (int64, error) {
	var granting []*Review // only these can be counted: no person lookup and no Git comparison for the others
	for _, r := range reviews {
		if r.Official {
			granting = append(granting, r)
		}
	}
	counting, err := CountingApprovals(ctx, pb, pr, granting)
	if err != nil {
		return 0, err
	}
	seen := map[int64]bool{}
	for _, r := range counting {
		if seen[r.ReviewerID] {
			continue
		}
		if pb != nil && !pr.HasMerged && !pr.Issue.IsClosed {
			official, err := git_model.IsUserOfficialReviewer(ctx, pb, r.Reviewer)
			if err != nil {
				return 0, err
			}
			if !official {
				continue
			}
		}
		seen[r.ReviewerID] = true
	}
	return int64(len(seen)), nil
}
