// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuequery

import (
	"context"
	"strings"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion "gitea.dev/models/slithub/repodeletion"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/indexer"
	issue_indexer "gitea.dev/modules/indexer/issues"
	"gitea.dev/modules/log"
	"gitea.dev/modules/optional"

	"xorm.io/builder"
)

// maxCandidates bounds every set read into memory (D12). It is an internal robustness bound no operator sets, so it
// is not a registry limit (A-50); a variable so that a test can lower it.
var maxCandidates = 10000

// capped cuts ids to maxCandidates, in the order read, and says so in the log.
func capped(what string, ids []int64) []int64 {
	if len(ids) > maxCandidates {
		log.Warn("slithub issue query: more than %d %s, the rest is left out", maxCandidates, what)
		return ids[:maxCandidates]
	}
	return ids
}

// OverviewParams are the parts of a dashboard search that the issue options do not carry.
type OverviewParams struct {
	Words, SearchMode string
	Hidden            func(ownerID int64) bool // owners this request may not see; nil when nothing is gated
	OneRepo           bool                     // the caller's list spans one repository; else a repo: token decides
}

// Overview is the database path of a dashboard with qualifiers (D5): the indexer options cannot carry a condition.
// opts holds the dashboard's repository set, filter mode, state, sort and page. It returns the IDs of the page and
// the open and closed counts.
func Overview(ctx context.Context, q Query, doer *user_model.User, opts *issues_model.IssuesOptions, p OverviewParams) (ids []int64, open, closed int64, err error) {
	base := opts.Copy(func(o *issues_model.IssuesOptions) {
		o.Paginator, o.IsClosed, o.IssueIDs = nil, optional.None[bool](), nil
		// as the unqualified dashboard (ToDBOptions): RepoIDs and AllPublic are the whole scope, no access predicate
		o.Doer, o.Owner, o.Team = nil, nil, nil
	})
	// repositories the request may not see leave every set, count and page
	exclude := slithub_repodeletion.NotPendingCond("issue.repo_id")
	if p.Hidden != nil {
		hidden, err := hiddenOwners(ctx, opts, p.Hidden)
		if err != nil {
			return nil, 0, 0, err
		}
		if len(hidden) > 0 {
			exclude = exclude.And(builder.NotIn("issue.repo_id", builder.Select("id").From("repository").Where(builder.In("owner_id", hidden))))
		}
	}
	base.SlithubCond = exclude

	if p.Words != "" {
		search := issue_indexer.ToSearchOptions(p.Words, base).Copy(func(o *issue_indexer.SearchOptions) {
			o.SearchMode = indexer.SearchModeType(p.SearchMode)
			o.SortBy = issue_indexer.SortByCreatedDesc // the bound keeps the newest, or the best scored with relevance
		}, IndexerOrder(opts.SortType))
		hits, _, err := issue_indexer.SearchIssues(ctx, search)
		if err != nil || len(hits) == 0 {
			return nil, 0, 0, err
		}
		base.IssueIDs = capped("keyword hits", hits)
	}

	kind := Issues
	if opts.IsPull.Value() {
		kind = Pulls
	}
	repos := q.values("repo")
	oneRepo := len(repos) == 1 && len(q.values("user"))+len(q.values("org")) == 0 && strings.Contains(repos[0], "/")
	cond, err := q.Cond(ctx, doer, View{Kind: kind, OneRepo: oneRepo || p.OneRepo, Base: base})
	if err != nil {
		return nil, 0, 0, err
	}
	if cond != nil {
		base.SlithubCond = exclude.And(cond)
	}

	count := func(isClosed bool) (int64, error) {
		return issues_model.CountIssues(ctx, base.Copy(func(o *issues_model.IssuesOptions) { o.IsClosed = optional.Some(isClosed) }))
	}
	if open, err = count(false); err != nil {
		return nil, 0, 0, err
	}
	if closed, err = count(true); err != nil {
		return nil, 0, 0, err
	}
	list := base.Copy(func(o *issues_model.IssuesOptions) { o.IsClosed, o.Paginator = opts.IsClosed, opts.Paginator })
	ids, err = PageIDs(ctx, list)
	return ids, open, closed, err
}

// hiddenOwners asks hidden once for every owner of a candidate repository.
func hiddenOwners(ctx context.Context, opts *issues_model.IssuesOptions, hidden func(int64) bool) ([]int64, error) {
	cond := builder.In("`repository`.id", opts.RepoIDs)
	if opts.AllPublic {
		cond = builder.Or(cond, repo_model.PublicRepoUnderPublicOwnerCond())
	}
	var owners, out []int64
	if err := db.GetEngine(ctx).Table("repository").Where(cond).Distinct("owner_id").Find(&owners); err != nil {
		return nil, err
	}
	for _, id := range owners {
		if hidden(id) {
			out = append(out, id)
		}
	}
	return out, nil
}
