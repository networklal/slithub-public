// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package issuequery reads the search qualifiers of the issue and change-request lists and dashboards
// (BR-CR-03-018, W18-CR03b D9, D10; 15-SEARCH-01, W18-SEARCH01b).
package issuequery

import (
	"context"
	"slices"
	"strings"

	issues_model "gitea.dev/models/issues"
	slithub_reviewer "gitea.dev/models/slithub/reviewer"
	user_model "gitea.dev/models/user"
)

const (
	tokenUser = "review-requested:"
	tokenTeam = "team-review-requested:"
	meName    = "@me"

	maxQualifiers = 10 // qualifier tokens read per search text (A-50, R9); further ones stay words
)

type teamRef struct{ org, team string }

// token is one qualifier; value is lower-cased except for dates.
type token struct{ key, value string }

// Query holds the qualifiers found in a search text.
type Query struct {
	users  []string // review-requested:
	teams  []teamRef
	tokens []token // every other qualifier, sort: included, in order
	words  []string

	draftsHiddenOf int64 // set by HideOwnDrafts // slithub: BR-CR-01-023
}

// Parse removes the qualifier tokens from keyword and returns the remaining words, in order, and the query.
// A token with no or an unreadable value and an unknown key stay words. Values are single words: quotes are not read.
func Parse(keyword string) (rest string, q Query) {
	for _, w := range strings.Fields(keyword) {
		lw := strings.ToLower(w)
		full := len(q.users)+len(q.teams)+len(q.tokens) >= maxQualifiers
		switch {
		case full:
			q.words = append(q.words, w)
		case strings.HasPrefix(lw, tokenTeam) && len(lw) > len(tokenTeam):
			o, t, ok := strings.Cut(lw[len(tokenTeam):], "/")
			if !ok || o == "" || t == "" {
				q.words = append(q.words, w)
				continue
			}
			q.teams = append(q.teams, teamRef{o, t})
		case strings.HasPrefix(lw, tokenUser) && len(lw) > len(tokenUser):
			q.users = append(q.users, lw[len(tokenUser):])
		default:
			if t, ok := readToken(w); ok {
				q.tokens = append(q.tokens, t)
			} else {
				q.words = append(q.words, w)
			}
		}
	}
	return strings.Join(q.words, " "), q
}

// keyValues lists the keys with a closed set of values; nil means any value.
var keyValues = map[string][]string{
	"is":       {"open", "closed", "merged", "locked", "queued", "archived", "public", "internal", "private", "issue", "pr"},
	"type":     {"issue", "pr", "mr"},
	"state":    {"open", "closed"},
	"archived": {"true", "false"},
	"draft":    {"true", "false"},
	"review":   {"none", "required", "approved", "changes_requested"},
	"in":       {"title", "body", "comments"},
	"sort":     nil, "user": nil, "org": nil, "repo": nil,
	"author": nil, "assignee": nil, "mentions": nil, "commenter": nil, "involves": nil, "team": nil,
	"reviewed-by": nil, "user-review-requested": nil, "review-involves": nil,
	"created": nil, "updated": nil, "closed": nil, "merged": nil,
}

func isDateKey(key string) bool {
	return key == "created" || key == "updated" || key == "closed" || key == "merged"
}

func readToken(word string) (token, bool) {
	key, value, ok := strings.Cut(word, ":")
	key = strings.ToLower(key)
	allowed, known := keyValues[key]
	if !ok || !known || value == "" || strings.Contains(value, `"`) {
		return token{}, false
	}
	if !isDateKey(key) {
		value = strings.ToLower(value)
	}
	if allowed != nil {
		parts := []string{value}
		if key == "in" {
			parts = strings.Split(value, ",")
		}
		for _, p := range parts {
			if !slices.Contains(allowed, p) {
				return token{}, false
			}
		}
	}
	return token{key, value}, true
}

// values returns the values of every token of key.
func (q Query) values(key string) []string {
	var out []string
	for _, t := range q.tokens {
		if t.key == key {
			out = append(out, t.value)
		}
	}
	return out
}

// Active tells whether the query filters; a sort alone does not.
func (q Query) Active() bool {
	return q.draftsHiddenOf != 0 || q.reviewActive() || slices.ContainsFunc(q.tokens, func(t token) bool { return t.key != "sort" }) // slithub: BR-CR-01-023
}

// reviewActive tells whether the query holds a CR03b review request qualifier.
func (q Query) reviewActive() bool { return len(q.users) > 0 || len(q.teams) > 0 }

// IssueIDs gives the intersection of the sets of all qualifiers within repoID. A name that resolves to nothing, or
// @me with no doer, gives an active, empty (non-nil) set: it must never lift the filter.
func (q Query) IssueIDs(ctx context.Context, doer *user_model.User, repoID int64) (ids []int64, active bool, err error) {
	if !q.reviewActive() {
		return nil, false, nil
	}
	var sets [][]int64
	for _, name := range q.users {
		id, err := userID(ctx, doer, name)
		if err != nil {
			return nil, true, err
		}
		if id == 0 {
			return []int64{}, true, nil
		}
		// A-349: another user's set counts direct requests only; the doer's own set keeps team requests.
		set, err := slithub_reviewer.UserRequestedIssueIDs(ctx, repoID, id, doer != nil && id == doer.ID)
		if err != nil {
			return nil, true, err
		}
		sets = append(sets, set)
	}
	for _, t := range q.teams {
		id, err := teamID(ctx, t)
		if err != nil {
			return nil, true, err
		}
		if id == 0 {
			return []int64{}, true, nil
		}
		set, err := slithub_reviewer.TeamRequestedIssueIDs(ctx, repoID, id)
		if err != nil {
			return nil, true, err
		}
		sets = append(sets, set)
	}
	ids = sets[0]
	for _, s := range sets[1:] {
		ids = intersect(ids, s)
	}
	if ids == nil {
		ids = []int64{}
	}
	return ids, true, nil
}

func intersect(a, b []int64) []int64 {
	out := []int64{}
	for _, id := range a {
		if slices.Contains(b, id) {
			out = append(out, id)
		}
	}
	return out
}

// Apply combines the query with the keyword result of the list (D10). A query with no review request returns
// keywordIDs and stats unchanged. Otherwise it returns the ID set (never nil: nil means "no filter") with empty
// stats when the set is empty, or nil stats so the base counts over the set, and sets statsOpts.IssueIDs.
func Apply(ctx context.Context, q Query, doer *user_model.User, repoID int64, searched bool, keywordIDs []int64, stats *issues_model.IssueStats, statsOpts *issues_model.IssuesOptions) ([]int64, *issues_model.IssueStats, error) {
	if !q.reviewActive() {
		return keywordIDs, stats, nil
	}
	ids, _, err := q.IssueIDs(ctx, doer, repoID)
	if err != nil {
		return nil, nil, err
	}
	if searched {
		ids = intersect(keywordIDs, ids) // the keyword order is the relevance order
	}
	statsOpts.IssueIDs = ids
	if len(ids) == 0 {
		return []int64{}, &issues_model.IssueStats{}, nil
	}
	return ids, nil, nil
}
