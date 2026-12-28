// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package history // slithub: BR-REPO-02-053

import (
	"context"
	"errors"

	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	history_model "gitea.dev/models/slithub/history"
	"gitea.dev/models/slithub/reviewcomment" // slithub: BR-COLLAB-02-001
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/convert"
	slithub_pullview "gitea.dev/services/slithub/pullview"
)

// resolve checks the caller may read change requests (RD-26), validates sha and resolves it to the full commit ID.
func resolve(ctx context.Context, perm access_model.Permission, gitRepo *git.Repository, sha string) (string, error) {
	if !slithub_pullview.MayReadPulls(perm) {
		return "", util.ErrNotExist
	}
	if !ValidSHA(sha) {
		return "", ErrBadSHA{}
	}
	c, err := gitRepo.GetCommit(ctx, sha)
	if err != nil {
		if git.IsErrNotExist(err) || errors.Is(err, util.ErrNotExist) {
			return "", util.ErrNotExist
		}
		return "", err
	}
	return c.ID.String(), nil
}

// loaded returns the submitted code comments made on the commit, with the data the API conversion reads.
func loaded(ctx context.Context, repo *repo_model.Repository, sha string) ([]*issues_model.Comment, error) {
	comments, err := history_model.CodeCommentsOnCommit(ctx, repo.ID, sha)
	if err != nil {
		return nil, err
	}
	ids := make([]int64, len(comments)) // slithub: BR-COLLAB-02-001
	for i, c := range comments {        // slithub: BR-COLLAB-02-001
		ids[i] = c.ID // slithub: BR-COLLAB-02-001
	} // slithub: BR-COLLAB-02-001
	rows, err := reviewcomment.ByComments(ctx, ids) // slithub: BR-COLLAB-02-001
	if err != nil {                                 // slithub: BR-COLLAB-02-001
		return nil, err // slithub: BR-COLLAB-02-001
	} // slithub: BR-COLLAB-02-001
	for _, c := range comments { // slithub: BR-COLLAB-02-001
		if c.Slithub = rows[c.ID]; c.Slithub == nil { // slithub: BR-COLLAB-02-001
			c.Slithub = new(reviewcomment.ReviewComment) // slithub: BR-COLLAB-02-001
		} // slithub: BR-COLLAB-02-001
	} // slithub: BR-COLLAB-02-001
	list := issues_model.CommentList(comments)
	if err := list.LoadIssues(ctx); err != nil {
		return nil, err
	}
	if err := list.LoadPosters(ctx); err != nil {
		return nil, err
	}
	for _, c := range comments {
		if err := c.LoadResolveDoer(ctx); err != nil {
			return nil, err
		}
		if c.Issue == nil {
			continue
		}
		if err := c.Issue.LoadRepo(ctx); err != nil {
			return nil, err
		}
	}
	return comments, nil
}

// Page returns the p-th page of all; a page past the end is empty (the start never overflows).
func Page[T any](all []T, p, limit int) []T {
	if limit > 0 && p-1 > len(all)/limit {
		return all[:0]
	}
	start := min(max(p-1, 0)*limit, len(all))
	return all[start:min(start+limit, len(all))]
}

// CommitComments lists the submitted change-request code comments made on a commit, oldest first (RD-23).
// It returns the page and the total.
func CommitComments(ctx context.Context, doer *user_model.User, perm access_model.Permission, repo *repo_model.Repository, gitRepo *git.Repository, sha string, p, limit int) ([]*api.PullReviewComment, int, error) {
	full, err := resolve(ctx, perm, gitRepo, sha)
	if err != nil {
		return nil, 0, err
	}
	comments, err := loaded(ctx, repo, full)
	if err != nil {
		return nil, 0, err
	}
	out := make([]*api.PullReviewComment, 0, limit)
	for _, c := range Page(comments, p, limit) {
		out = append(out, convert.ToPullReviewComment(ctx, c, doer))
	}
	return out, len(comments), nil
}

// CommitDiscussions groups the comments of a commit by change request, path and line, in the order of each group's
// first comment (RD-24). It returns the page and the total.
func CommitDiscussions(ctx context.Context, doer *user_model.User, perm access_model.Permission, repo *repo_model.Repository, gitRepo *git.Repository, sha string, p, limit int) ([]*api.SlithubCommitDiscussion, int, error) {
	full, err := resolve(ctx, perm, gitRepo, sha)
	if err != nil {
		return nil, 0, err
	}
	comments, err := loaded(ctx, repo, full)
	if err != nil {
		return nil, 0, err
	}
	type key struct {
		issue int64
		path  string
		line  int64
	}
	index := map[key]int{}            // slithub: BR-COLLAB-02-001
	var all [][]*issues_model.Comment // slithub: BR-COLLAB-02-001: converted below, the returned page only
	for _, c := range comments {
		if c.Issue == nil {
			continue
		}
		k := key{c.IssueID, c.TreePath, c.Line}
		i, ok := index[k]
		if !ok {
			i, index[k] = len(all), len(all) // slithub: BR-COLLAB-02-001
			all = append(all, nil)           // slithub: BR-COLLAB-02-001
		}
		all[i] = append(all[i], c) // slithub: BR-COLLAB-02-001
	}
	out := make([]*api.SlithubCommitDiscussion, 0, len(Page(all, p, limit))) // slithub: BR-COLLAB-02-001
	for _, group := range Page(all, p, limit) {                              // slithub: BR-COLLAB-02-001
		first := group[0]                                                                                                                        // slithub: BR-COLLAB-02-001
		d := &api.SlithubCommitDiscussion{Pull: first.Issue.Index, Path: first.TreePath, Line: first.Line, Comments: []*api.PullReviewComment{}} // slithub: BR-COLLAB-02-001
		for _, c := range group {                                                                                                                // slithub: BR-COLLAB-02-001
			d.Comments = append(d.Comments, convert.ToPullReviewComment(ctx, c, doer)) // slithub: BR-COLLAB-02-001
		} // slithub: BR-COLLAB-02-001
		out = append(out, d) // slithub: BR-COLLAB-02-001
	} // slithub: BR-COLLAB-02-001
	return out, len(all), nil // slithub: BR-COLLAB-02-001
}

// CommitPullRequests lists the change requests that contain a commit (RD-25). It returns the page and the total.
func CommitPullRequests(ctx context.Context, doer *user_model.User, perm access_model.Permission, repo *repo_model.Repository, gitRepo *git.Repository, sha string, p, limit int) ([]*api.PullRequest, int, error) {
	full, err := resolve(ctx, perm, gitRepo, sha)
	if err != nil {
		return nil, 0, err
	}
	prs := slithub_pullview.CommitPulls(ctx, perm, repo, full, false)
	out := make([]*api.PullRequest, 0, limit)
	for _, pr := range Page(prs, p, limit) {
		if a := convert.ToAPIPullRequest(ctx, pr, doer); a != nil {
			out = append(out, a)
		}
	}
	return out, len(prs), nil
}
