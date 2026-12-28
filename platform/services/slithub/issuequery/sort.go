// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuequery

import (
	"context"
	"slices"
	"strconv"
	"strings"

	issues_model "gitea.dev/models/issues"
	issue_indexer "gitea.dev/modules/indexer/issues"
	"gitea.dev/modules/setting"
)

const (
	sortRelevance    = "relevance"
	sortRelevanceAsc = "relevance-asc"
)

// issueSorts maps a sort field to the list sort types: descending (the default direction), ascending.
var issueSorts = map[string][2]string{
	sortRelevance: {sortRelevance, sortRelevanceAsc},
	"created":     {"latest", "oldest"},
	"updated":     {"recentupdate", "leastupdate"},
	"comments":    {"mostcomment", "leastcomment"},
}

var repoSorts = map[string][2]string{
	"created": {"newest", "oldest"},
	"updated": {"recentupdate", "leastupdate"},
	"stars":   {"moststars", "feweststars"},
	"forks":   {"mostforks", "fewestforks"},
}

func lookupSort(sorts map[string][2]string, value string) string {
	field, dir := value, "desc"
	if i := strings.LastIndexByte(value, '-'); i >= 0 {
		field, dir = value[:i], value[i+1:]
	}
	keys, ok := sorts[field]
	switch {
	case ok && dir == "desc":
		return keys[0]
	case ok && dir == "asc":
		return keys[1]
	}
	return ""
}

// RelevanceOffered tells whether relevance can order a search for words: there are words, they are not a number
// (the database answers those, without a score) and the issue indexer scores its matches.
func RelevanceOffered(words string) bool {
	_, err := strconv.Atoi(words)
	return words != "" && err != nil && (setting.Indexer.IssueType == "bleve" || setting.Indexer.IssueType == "elasticsearch")
}

// IsRelevance tells whether sortType orders by the match score.
func IsRelevance(sortType string) bool {
	return sortType == sortRelevance || sortType == sortRelevanceAsc
}

// ResolveSort gives the sort type of an issue list: the last sort: token, else the sort parameter, else relevance
// while words remain, else the view default. A sort of another object type is ignored (SR-2 to SR-4).
func ResolveSort(q Query, form, viewDefault, words string) string {
	offered := RelevanceOffered(words)
	if v := q.values("sort"); len(v) > 0 {
		if s := lookupSort(issueSorts, v[len(v)-1]); s != "" && (!IsRelevance(s) || offered) {
			return s
		}
	}
	switch {
	case IsRelevance(form) && !offered:
		return viewDefault
	case form != "":
		return form
	case offered:
		return sortRelevance
	}
	return viewDefault
}

// IndexerOrder orders a keyword search by the match score for a relevance sort and changes nothing otherwise.
func IndexerOrder(sortType string) func(*issue_indexer.SearchOptions) {
	return func(o *issue_indexer.SearchOptions) {
		switch sortType {
		case sortRelevance:
			o.SortBy = "-_score"
		case sortRelevanceAsc:
			o.SortBy = "_score"
		}
	}
}

// RelevancePage filters opts.IssueIDs, the keyword hits in score order, by the other conditions of opts and cuts
// the page of opts.Paginator from what remains, keeping that order.
func RelevancePage(ctx context.Context, opts *issues_model.IssuesOptions) ([]int64, error) {
	if len(opts.IssueIDs) == 0 {
		return nil, nil // an empty IssueIDs would mean no filter
	}
	kept, _, err := issues_model.IssueIDs(ctx, opts.Copy(func(o *issues_model.IssuesOptions) { o.Paginator = nil }))
	if err != nil {
		return nil, err
	}
	keep := make(map[int64]bool, len(kept))
	for _, id := range kept {
		keep[id] = true
	}
	ordered := slices.DeleteFunc(slices.Clone(opts.IssueIDs), func(id int64) bool { return !keep[id] })
	if p := opts.Paginator; p != nil && p.PageSize > 0 {
		skip := min(max(p.Page-1, 0)*p.PageSize, len(ordered))
		ordered = ordered[skip:min(skip+p.PageSize, len(ordered))]
	}
	return ordered, nil
}

// RepoSort takes the sort: tokens out of a repository search. ok reports that there was one; key is the
// repo_model.OrderByFlatMap key of the last, empty when it names no repository ordering.
func RepoSort(keyword string) (rest, key string, ok bool) {
	var words []string
	for _, w := range strings.Fields(keyword) {
		if t, is := readToken(w); is && t.key == "sort" {
			key, ok = lookupSort(repoSorts, t.value), true
			continue
		}
		words = append(words, w)
	}
	if !ok {
		return keyword, "", false
	}
	return strings.Join(words, " "), key, true
}

// Strip kinds.
const (
	StripSort  = "sort"  // every sort: token
	StripState = "state" // every token that sets the shown state (SR-29)
)

// Strip removes the tokens of one kind from a search text, keeping every other word as typed.
func Strip(keyword, kind string) string {
	words := slices.DeleteFunc(strings.Fields(keyword), func(w string) bool {
		t, ok := readToken(w)
		if !ok {
			return false
		}
		if kind == StripSort {
			return t.key == "sort"
		}
		_, sets := stateOf(t)
		return sets
	})
	return strings.Join(words, " ")
}

// SetListData sets the template data of a list page: the search text without the tokens its sort links and its
// state tabs replace, and whether "Best match" is offered.
func SetListData(data map[string]any, keyword, words string) {
	data["SlithubKeywordNoSort"] = Strip(keyword, StripSort)
	data["SlithubKeywordNoState"] = Strip(keyword, StripState)
	data["SlithubRelevanceOffered"] = RelevanceOffered(words)
}

// PageIDs returns the page of issue IDs of a list: in score order for a relevance search, else as the database sorts.
func PageIDs(ctx context.Context, opts *issues_model.IssuesOptions) ([]int64, error) {
	if IsRelevance(opts.SortType) && len(opts.IssueIDs) > 0 {
		return RelevancePage(ctx, opts)
	}
	ids, _, err := issues_model.IssueIDs(ctx, opts)
	return ids, err
}
