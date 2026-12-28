// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package search

import (
	"context"
	"strings"
	"unicode/utf8"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
)

// Item is one result: a title link, a line of context and, for a thread, its state. All text is plain (SEC-27).
type Item struct {
	Title, URL, Meta string
	Lines            []string
	State            string // "resolved", "unresolved" or ""
}

// Language is one entry of the sidebar filter.
type Language struct {
	Name  string
	Count int64
}

// Notices of the results view; each is a locale key.
const (
	NoticeTooShort     = "slithub.search.too_short"
	NoticeTooLong      = "slithub.search.too_long"
	NoticeNarrow       = "slithub.search.narrow"
	NoticeNeedScope    = "slithub.search.commits_need_scope"
	NoticeCapped       = "slithub.search.commits_capped"
	NoticePartial      = "slithub.search.commits_partial"
	NoticeCodeDownline = "search.code_search_unavailable"
)

// Notice is a message above the results; N is its number, 0 when it has none.
type Notice struct {
	Key string
	N   int64
}

// Request is one view of the results page.
type Request struct {
	Doer     *user_model.User
	Scope    *Scope
	Type     string
	Text     string // cleaned by the caller
	Language string
	Page     int
	Sort     string                   // the sort parameter; used only when the type offers it
	Hide     func(ownerID int64) bool // nil while nothing is gated
	NoRun    bool                     // the second factor is overdue (SA-40)
}

// Response is what the page shows.
type Response struct {
	Types     []string
	Type      string
	Counts    map[string]int64 // a type without a computed count is absent
	Items     []Item
	Languages []Language
	Sorts     []string // the orderings the active type offers
	Sort      string   // the ordering in use
	Notices   []Notice
	Refused   bool // no results region
}

// result is what one type gives.
type result struct {
	items     []Item
	total     int64
	languages []Language
	sorts     []string
	sort      string
	notices   []Notice
	refused   bool // the notices say why nothing was searched
}

type runner func(ctx context.Context, r *Request, page int) (result, error)

var runners map[string]runner

func init() {
	runners = map[string]runner{
		TypeRepositories: repositories,
		TypeCode:         code,
		TypeIssues:       issues,
		TypePulls:        pulls,
		TypeCommits:      commits,
		TypeUsers:        users,
		TypeTopics:       topics,
		TypePackages:     packages,
		TypeDiscussions:  discussions,
		TypeComments:     comments,
		TypeWikis:        wikis,
		TypeMilestones:   milestones,
	}
}

func pageSize() int { return setting.UI.ExplorePagingNum }

// pageOf cuts one page out of a list read whole.
func pageOf[T any](all []T, page int) []T {
	from := min(max(page-1, 0)*pageSize(), len(all))
	return all[from:min(from+pageSize(), len(all))]
}

func snippet(line string) string {
	line = strings.TrimSpace(strings.ToValidUTF8(line, ""))
	if utf8.RuneCountInString(line) > maxSnippet {
		return string([]rune(line)[:maxSnippet])
	}
	return line
}

// gitBacked types read repositories on disk; one bad repository must not break the page.
func gitBacked(t string) bool { return t == TypeCode || t == TypeCommits || t == TypeWikis }

// Run searches every offered type, for its count, and returns the items of the active one.
func Run(ctx context.Context, r *Request) (*Response, error) {
	if err := r.Scope.DropHidden(ctx, r.Doer, r.Hide); err != nil {
		return nil, err
	}
	res := &Response{Types: Types(r.Scope, r.Doer), Counts: map[string]int64{}}
	res.Type = Pick(res.Types, r.Type)

	refuse := func(n Notice) (*Response, error) {
		res.Notices, res.Refused = []Notice{n}, true
		return res, nil
	}
	length := int64(utf8.RuneCountInString(r.Text))
	if length > MaxQueryChars {
		return refuse(Notice{NoticeTooLong, MaxQueryChars})
	}
	if least := registry.Int(registry.KeySearchMinQueryLength, registry.Scope{}); length < least {
		return refuse(Notice{NoticeTooShort, least})
	}
	if r.NoRun {
		for _, t := range res.Types {
			res.Counts[t] = 0
		}
		return res, nil
	}

	for _, t := range res.Types {
		active := t == res.Type
		if t == TypeCommits && r.Scope.Kind != Repo && !active {
			continue // a fan-out for a tab count alone would cost too much (SA-12)
		}
		page, req := 1, *r
		if active {
			page = max(r.Page, 1)
		} else {
			req.Language = "" // its tab link drops the language, so its count does too
		}
		out, err := runners[t](ctx, &req, page)
		if err != nil {
			if !active && gitBacked(t) {
				log.Error("slithub search: the %s count of scope %q: %v", t, r.Scope.Value(), err)
				continue
			}
			return nil, err
		}
		if !out.refused {
			res.Counts[t] = out.total
		}
		if active {
			res.Items, res.Languages, res.Notices, res.Refused = out.items, out.languages, out.notices, out.refused
			res.Sorts, res.Sort = out.sorts, out.sort
		}
	}
	return res, nil
}
