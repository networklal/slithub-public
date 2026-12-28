// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package search

import (
	"context"
	"slices"
	"strconv"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/slithub/registry"
	slithub_issuequery "gitea.dev/services/slithub/issuequery"
)

// searchIssues is a variable so that a test can count the calls.
var searchIssues = slithub_issuequery.Overview

// maxNarrowedRepos bounds a repository list that a scope token narrowed (a longer IN list breaks SQLite).
const maxNarrowedRepos = 30000

// TooBroad tells whether an issue search over count readable repositories must be narrowed, and the bound (SA-24).
func TooBroad(scoped bool, text string, count int64) (int64, bool) {
	if scoped {
		return maxNarrowedRepos, count > maxNarrowedRepos
	}
	limit := registry.Int(registry.KeySearchMaxRepositories, registry.Scope{})
	return limit, text != "" && count > limit
}

// TooBroadDashboard is TooBroad for the repository set of a dashboard.
func TooBroadDashboard(ctx context.Context, doer *user_model.User, q slithub_issuequery.Query, keyword string, opts *issues_model.IssuesOptions) (int64, bool, error) {
	if keyword == "" || q.Scoped() {
		return 0, false, nil
	}
	count := int64(len(opts.RepoIDs))
	if opts.AllPublic {
		var err error
		if count, err = db.GetEngine(ctx).Where(repo_model.AccessibleRepositoryCondition(doer, unit.TypeInvalid)).Count(new(repo_model.Repository)); err != nil {
			return 0, false, err
		}
	}
	limit, broad := TooBroad(false, keyword, count)
	return limit, broad, nil
}

func issues(ctx context.Context, r *Request, page int) (result, error) {
	return issueList(ctx, r, page, false)
}

func pulls(ctx context.Context, r *Request, page int) (result, error) {
	return issueList(ctx, r, page, true)
}

func issueList(ctx context.Context, r *Request, page int, isPull bool) (result, error) {
	var out result
	words, q := slithub_issuequery.Parse(r.Text)
	u := unit.TypeIssues
	if isPull {
		u = unit.TypePullRequests
	}
	cond := RepoCond(r.Scope, r.Doer, u)
	var tokens ScopeTokens
	tokens.Repos, tokens.Users, tokens.Orgs = q.ScopeValues()
	narrow, err := tokens.cond(ctx)
	if err != nil {
		return out, err
	}
	if narrow != nil {
		cond = cond.And(narrow)
	}
	if r.Scope.Kind != Repo {
		count, err := db.GetEngine(ctx).Where(cond).Count(new(repo_model.Repository))
		if err != nil {
			return out, err
		}
		if limit, broad := TooBroad(q.Scoped(), r.Text, count); broad {
			return result{refused: true, notices: []Notice{{NoticeNarrow, limit}}}, nil
		}
	}
	out.sorts = []string{"latest", "oldest", "recentupdate", "leastupdate", "mostcomment", "leastcomment"}
	if slithub_issuequery.RelevanceOffered(words) {
		out.sorts = append([]string{"relevance"}, out.sorts...)
	}
	form := ""
	if slices.Contains(out.sorts, r.Sort) {
		form = r.Sort
	}
	out.sort = slithub_issuequery.ResolveSort(q, form, "recentupdate", words)
	ids, err := repoIDs(ctx, cond)
	if err != nil || len(ids) == 0 { // SA-34: an empty list would lift the repository filter
		return out, err
	}
	opts := &issues_model.IssuesOptions{
		RepoIDs:   ids,
		IsPull:    optional.Some(isPull),
		SortType:  out.sort,
		Paginator: &db.ListOptions{Page: page, PageSize: pageSize()},
	}
	found, open, closed, err := searchIssues(ctx, q, r.Doer, opts, slithub_issuequery.OverviewParams{Words: words, Hidden: r.Hide, OneRepo: r.Scope.Kind == Repo})
	if err != nil {
		return out, err
	}
	out.total = open + closed
	list, err := issues_model.GetIssuesByIDs(ctx, found, true)
	if err != nil {
		return out, err
	}
	if _, err := list.LoadRepositories(ctx); err != nil {
		return out, err
	}
	for _, issue := range list {
		out.items = append(out.items, Item{Title: issue.Title, URL: issue.Link(), Meta: issue.Repo.FullName() + "#" + strconv.FormatInt(issue.Index, 10)})
	}
	return out, nil
}
