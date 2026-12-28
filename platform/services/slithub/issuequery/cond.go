// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuequery

import (
	"context"
	"slices"
	"strings"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	mergequeue_model "gitea.dev/models/slithub/mergequeue"
	slithub_repovisibility "gitea.dev/models/slithub/repovisibility"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/structs"

	"xorm.io/builder"
)

// Kind is the kind of items a view lists.
type Kind int

const (
	Mixed Kind = iota // the milestone issue page lists issues and change requests (SR-30)
	Issues
	Pulls
)

// ViewKind narrows a mixed list to the kinds the viewer can read.
func ViewKind(isPull optional.Option[bool], canIssues, canPulls bool) Kind {
	switch {
	case isPull.Has() && isPull.Value(), !isPull.Has() && !canIssues:
		return Pulls
	case isPull.Has() || !canPulls:
		return Issues
	}
	return Mixed
}

// View describes the list a query filters.
type View struct {
	Kind    Kind
	RepoID  int64 // 0 on a dashboard
	OneRepo bool  // the list spans one repository (SR-17)
	// Base is the readable scope of the list; sets evaluated in Go read their candidates inside it.
	Base *issues_model.IssuesOptions
}

// maxInWords bounds the distinct words an in: qualifier tests, each with up to three locations (SEC-05). It is an
// internal robustness bound no operator sets (A-50).
const maxInWords = 32

// distinctWords keeps each word once, ignoring case, and stops one past maxInWords.
func distinctWords(words []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, w := range words {
		if lw := strings.ToLower(w); !seen[lw] && len(out) <= maxInWords {
			seen[lw] = true
			out = append(out, w)
		}
	}
	return out
}

// never matches nothing: a qualifier that resolves to nothing must not lift the filter.
func never() builder.Cond { return builder.Expr("1=0") }

func isPullCond(isPull bool) builder.Cond { return builder.Eq{"issue.is_pull": isPull} }

// Cond is the condition of the qualifiers over issue columns and sub-selects only, so that it is valid in every
// issue query. It is nil when there is nothing to add. The review request tokens of a repository list are left to
// Apply.
func (q Query) Cond(ctx context.Context, doer *user_model.User, view View) (builder.Cond, error) {
	if !q.Active() {
		return nil, nil
	}
	cond := builder.NewCond()
	switch view.Kind {
	case Issues:
		cond = cond.And(isPullCond(false))
	case Pulls:
		cond = cond.And(isPullCond(true))
	}
	if q.draftsHiddenOf != 0 { // slithub: BR-CR-01-023
		cond = cond.And(NotOwnDraft(q.draftsHiddenOf)) // slithub: BR-CR-01-023
	} // slithub: BR-CR-01-023
	var scopes []token
	var locations []string
	for _, t := range q.tokens {
		switch t.key {
		case "is":
			cond = cond.And(isCond(t.value))
		case "type":
			cond = cond.And(isPullCond(t.value != "issue"))
		case "state":
			cond = cond.And(builder.Eq{"issue.is_closed": t.value == "closed"})
		case "archived":
			cond = cond.And(archivedCond(t.value == "true"))
		case "in":
			locations = append(locations, strings.Split(t.value, ",")...)
		case "user", "org", "repo":
			scopes = append(scopes, t)
		}
	}
	var words []string
	if len(locations) > 0 {
		slices.Sort(locations)
		locations = slices.Compact(locations)
		// past the bound the query matches nothing: dropping a word would widen the result
		if words = distinctWords(q.words); len(words) > maxInWords {
			return never(), nil
		}
	}
	if len(scopes) > 0 {
		c, err := scopeCond(ctx, scopes)
		if err != nil {
			return nil, err
		}
		cond = cond.And(c)
	}
	for _, w := range words {
		cond = cond.And(wordCond(w, locations))
	}
	cond, err := q.peopleAndDates(ctx, doer, view, cond)
	if err != nil || !cond.IsValid() {
		return nil, err
	}
	return cond, nil
}

func isCond(value string) builder.Cond {
	switch value {
	case "open", "closed":
		return builder.Eq{"issue.is_closed": value == "closed"}
	case "merged":
		return builder.In("issue.id", builder.Select("issue_id").From("pull_request").Where(builder.Eq{"has_merged": true}))
	case "locked":
		return builder.Eq{"issue.is_locked": true}
	case "queued": // a scheduled automatic merge or a live merge queue entry (SR-8)
		return builder.In("issue.id", builder.Select("issue_id").From("pull_request").
			Where(builder.Eq{"has_merged": false}.And(builder.Or(
				builder.In("id", builder.Select("pull_id").From("pull_auto_merge")),
				builder.In("id", mergequeue_model.LivePullIDs())))))
	case "archived":
		return archivedCond(true)
	case "issue", "pr":
		return isPullCond(value == "pr")
	}
	return visibilityCond(slithub_repovisibility.Level(value))
}

func reposWhere(c builder.Cond) builder.Cond {
	return builder.In("issue.repo_id", builder.Select("id").From("repository").Where(c))
}

func archivedCond(archived bool) builder.Cond {
	return reposWhere(builder.Eq{"is_archived": archived})
}

// visibilityCond selects by the effective level of repovisibility.Effective (SR-10).
func visibilityCond(level slithub_repovisibility.Level) builder.Cond {
	owners := func(v structs.VisibleType) *builder.Builder {
		return builder.Select("id").From("`user`").Where(builder.Eq{"visibility": v})
	}
	ownedBy := func(v structs.VisibleType) builder.Cond { return builder.In("`repository`.owner_id", owners(v)) }
	open := builder.Eq{"`repository`.is_private": false}
	switch level {
	case slithub_repovisibility.Public:
		return reposWhere(builder.And(open, ownedBy(structs.VisibleTypePublic), slithub_repovisibility.ListExclusion()))
	case slithub_repovisibility.Internal:
		return reposWhere(builder.And(open, builder.NotIn("`repository`.owner_id", owners(structs.VisibleTypePrivate)),
			builder.Or(slithub_repovisibility.IncludeInternal("`repository`.id"), ownedBy(structs.VisibleTypeLimited))))
	}
	return reposWhere(builder.Or(builder.Eq{"`repository`.is_private": true}, ownedBy(structs.VisibleTypePrivate)))
}

// scopeCond is the union of the user:, org: and repo: tokens. It is added beside the readable set of the view.
func scopeCond(ctx context.Context, scopes []token) (builder.Cond, error) {
	var owners, repos []int64
	for _, t := range scopes {
		ownerName, repoName, isRepo := t.value, "", t.key == "repo"
		if isRepo {
			var ok bool
			if ownerName, repoName, ok = strings.Cut(t.value, "/"); !ok || repoName == "" {
				continue
			}
		}
		owner, err := user_model.GetUserByName(ctx, ownerName)
		if user_model.IsErrUserNotExist(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		switch {
		case isRepo:
			repo, err := repo_model.GetRepositoryByName(ctx, owner.ID, repoName)
			if repo_model.IsErrRepoNotExist(err) {
				continue
			} else if err != nil {
				return nil, err
			}
			repos = append(repos, repo.ID)
		case (t.key == "org") == owner.IsOrganization():
			owners = append(owners, owner.ID)
		}
	}
	cond := builder.NewCond()
	if len(repos) > 0 {
		cond = cond.Or(builder.In("issue.repo_id", repos))
	}
	if len(owners) > 0 {
		cond = cond.Or(reposWhere(builder.In("owner_id", owners)))
	}
	if !cond.IsValid() {
		return never(), nil
	}
	return cond, nil
}

// wordCond requires word in one of the chosen locations (SR-11).
func wordCond(word string, locations []string) builder.Cond {
	cond := builder.NewCond()
	for _, l := range locations {
		switch l {
		case "title":
			cond = cond.Or(db.BuildCaseInsensitiveLike("issue.name", word))
		case "body":
			cond = cond.Or(db.BuildCaseInsensitiveLike("issue.content", word))
		case "comments":
			cond = cond.Or(commentCond(db.BuildCaseInsensitiveLike("content", word)))
		}
	}
	return cond
}

// commentTypes are the comments a person writes (SR-15).
var commentTypes = []issues_model.CommentType{issues_model.CommentTypeComment, issues_model.CommentTypeCode, issues_model.CommentTypeReview}

// writtenComments selects the comments of a person that pass c. Those of a pending review are its author's alone.
func writtenComments(c builder.Cond) builder.Cond {
	pending := builder.Select("id").From("review").Where(builder.Eq{"type": issues_model.ReviewTypePending})
	return builder.And(builder.In("type", commentTypes),
		builder.Or(builder.IsNull{"review_id"}, builder.NotIn("review_id", pending)), c)
}

func commentCond(c builder.Cond) builder.Cond {
	return builder.In("issue.id", builder.Select("issue_id").From("comment").Where(writtenComments(c)))
}
