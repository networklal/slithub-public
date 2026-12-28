// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package switcher answers the project switcher and jump menu of the top bar (BR-SEARCH-04-001).
// It imports models and modules only; the handler passes the single-sign-on filter in.
package switcher

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"gitea.dev/models/db"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"

	"xorm.io/builder"
)

// Robustness constants (A-50), not registry limits.
const (
	maxIDs      = 10 // frequently visited IDs read from a request
	sectionCap  = 10 // projects per section
	yoursCap    = sectionCap
	maxQueryLen = 100 // characters of q
)

// ErrQueryLength is the refusal of a query longer than maxQueryLen (R6 rule name query_length).
var ErrQueryLength = fmt.Errorf("switcher: rule query_length: the query is longer than %d characters", maxQueryLen)

// Entry is one project in an answer.
type Entry struct {
	ID       int64  `json:"id"`
	FullName string `json:"full_name"`
	Link     string `json:"link"`
}

// Result is the answer of the switcher endpoint.
type Result struct {
	Frequent []Entry `json:"frequent"`
	Starred  []Entry `json:"starred"`
	Yours    []Entry `json:"yours"`
	Search   string  `json:"search"`
}

// ParseIDs reads at most maxIDs numeric IDs from a comma separated list and ignores the rest.
func ParseIDs(raw string) []int64 {
	ids := make([]int64, 0, maxIDs)
	for _, part := range strings.Split(raw, ",") {
		if len(ids) == maxIDs {
			break
		}
		if id, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err == nil && id > 0 {
			ids = append(ids, id)
		}
	}
	return ids
}

// canAccess reports whether doer may open repo, by the same resolver as the repository pages.
func canAccess(ctx context.Context, repo *repo_model.Repository, doer *user_model.User) (bool, error) {
	if err := repo.LoadOwner(ctx); err != nil {
		return false, err
	}
	perm, err := access_model.GetIndividualUserRepoPermission(ctx, repo, doer)
	if err != nil {
		return false, err
	}
	return perm.HasAnyUnitAccessOrPublicAccess(), nil
}

func entry(r *repo_model.Repository) Entry {
	return Entry{ID: r.ID, FullName: r.FullName(), Link: r.Link()}
}

// Query builds the answer for doer. keep (may be nil) drops repositories the caller must not name, for example
// those of an organisation that enforces single sign-on for the session; it only shrinks a section.
func Query(ctx context.Context, doer *user_model.User, q string, ids []int64, keep func(*repo_model.Repository) bool) (*Result, error) {
	if doer == nil { // the only caller is signed in; without a viewer no access condition would apply
		return nil, errors.New("switcher: a signed-in viewer is required")
	}
	if utf8.RuneCountInString(q) > maxQueryLen {
		return nil, ErrQueryLength
	}
	if keep == nil {
		keep = func(*repo_model.Repository) bool { return true }
	}
	res := &Result{Frequent: []Entry{}, Starred: []Entry{}, Yours: []Entry{}}
	projectsOnly := strings.HasPrefix(q, ":")
	s := strings.ToLower(strings.TrimPrefix(q, ":"))
	if q != "" && !projectsOnly {
		res.Search = setting.AppSubURL + "/explore/repos?q=" + url.QueryEscape(q)
	}

	// frequent: the supplied order is kept; an unknown, pending or inaccessible ID gives no trace
	for _, id := range ids {
		repo, err := repo_model.GetRepositoryByID(ctx, id)
		if repo_model.IsErrRepoNotExist(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		pending, err := slithub_repodeletion_model.IsPending(ctx, repo.ID)
		if err != nil {
			return nil, err
		}
		if pending {
			continue
		}
		if err = repo.LoadOwner(ctx); err != nil {
			return nil, err
		}
		if ok, err := canAccess(ctx, repo, doer); err != nil {
			return nil, err
		} else if !ok || !keep(repo) {
			continue
		}
		if s != "" && !strings.Contains(strings.ToLower(repo.FullName()), s) {
			continue
		}
		res.Frequent = append(res.Frequent, entry(repo))
	}

	base := repo_model.SearchRepoOptions{
		Actor:       doer,
		Private:     true,
		OrderBy:     db.SearchOrderByRecentUpdated + ", id ASC", // equal update times: without the ID the database chooses which ten
		ListOptions: db.ListOptions{Page: 1, PageSize: sectionCap},
	}
	list := func(opts repo_model.SearchRepoOptions) ([]Entry, error) {
		cond := repo_model.SearchRepositoryCondition(opts)
		if s != "" {
			cond = cond.And(nameCond(s))
		}
		repos, _, err := repo_model.SearchRepositoryByCondition(ctx, opts, cond, false)
		if err != nil {
			return nil, err
		}
		out := make([]Entry, 0, len(repos))
		for _, r := range repos {
			// the SQL condition admits a team member whose unit-scoped team reaches no enabled unit; the resolver is the authority
			if ok, err := canAccess(ctx, r, doer); err != nil {
				return nil, err
			} else if ok && keep(r) {
				out = append(out, entry(r))
			}
		}
		return out, nil
	}

	var err error
	starred := base
	starred.StarredByID = doer.ID
	if res.Starred, err = list(starred); err != nil {
		return nil, err
	}
	yours := base
	if q == "" {
		yours.OwnerID = doer.ID
	}
	yours.PageSize = yoursCap
	if res.Yours, err = list(yours); err != nil {
		return nil, err
	}
	return res, nil
}

// likeEscaper escapes the characters that are special to LIKE with ESCAPE '!'.
var likeEscaper = strings.NewReplacer("!", "!!", "%", "!%", "_", "!_")

// nameCond matches owner_name and lower_name by the lower-cased text s: a text without "/" is a substring of either
// column, "a/b" is an owner name ending in a and a name starting with b, more than one "/" matches nothing.
func nameCond(s string) builder.Cond {
	switch strings.Count(s, "/") {
	case 0:
		p := "%" + likeEscaper.Replace(s) + "%"
		return builder.Or(
			builder.Expr("LOWER(owner_name) LIKE ? ESCAPE '!'", p),
			builder.Expr("lower_name LIKE ? ESCAPE '!'", p),
		)
	case 1:
		owner, name, _ := strings.Cut(s, "/")
		return builder.And(
			builder.Expr("LOWER(owner_name) LIKE ? ESCAPE '!'", "%"+likeEscaper.Replace(owner)),
			builder.Expr("lower_name LIKE ? ESCAPE '!'", likeEscaper.Replace(name)+"%"),
		)
	}
	return builder.Expr("1 = 0")
}
