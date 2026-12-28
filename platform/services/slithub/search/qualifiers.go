// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package search

import (
	"context"
	"slices"
	"strings"
	"unicode/utf8"

	repo_model "gitea.dev/models/repo"
	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility"
	user_model "gitea.dev/models/user"
	slithub_issuequery "gitea.dev/services/slithub/issuequery"
)

type span struct {
	from, to int64
	ok       bool
}

// commitFilters are the qualifiers of SA-19. Values of one key form a union, different keys combine with AND.
type commitFilters struct {
	authors, committers           []person
	authorNames, committerNames   []string
	authorEmails, committerEmails []string
	authorDates, committerDates   []span
	merge, hashes, parents, trees []string
	visibility                    []string
}

// person is one author: or committer: value and, when it is a login, that user's activated addresses.
type person struct {
	value  string
	emails []string
}

func (p person) is(name, email string) bool {
	return strings.Contains(name, p.value) || strings.Contains(email, p.value) || slices.Contains(p.emails, email)
}

// add reads one word; false leaves it a message word.
func (f *commitFilters) add(key, value string) bool {
	lower := strings.ToLower(value)
	switch key {
	case "author":
		f.authors = append(f.authors, person{value: lower})
	case "committer":
		f.committers = append(f.committers, person{value: lower})
	case "author-name":
		f.authorNames = append(f.authorNames, lower)
	case "committer-name":
		f.committerNames = append(f.committerNames, lower)
	case "author-email":
		f.authorEmails = append(f.authorEmails, lower)
	case "committer-email":
		f.committerEmails = append(f.committerEmails, lower)
	case "author-date", "committer-date":
		from, to, ok := slithub_issuequery.DateRange(value)
		if key == "author-date" {
			f.authorDates = append(f.authorDates, span{from, to, ok})
		} else {
			f.committerDates = append(f.committerDates, span{from, to, ok})
		}
	case "merge":
		f.merge = append(f.merge, lower)
	case "hash":
		f.hashes = append(f.hashes, lower)
	case "parent":
		f.parents = append(f.parents, lower)
	case "tree":
		f.trees = append(f.trees, lower)
	case "is":
		if lower != "public" && lower != "private" && lower != "internal" {
			return false
		}
		f.visibility = append(f.visibility, lower)
	default:
		return false
	}
	return true
}

func (f *commitFilters) active() bool {
	return len(f.authors)+len(f.committers)+len(f.authorNames)+len(f.committerNames)+len(f.authorEmails)+
		len(f.committerEmails)+len(f.authorDates)+len(f.committerDates)+len(f.merge)+len(f.hashes)+len(f.parents)+
		len(f.trees)+len(f.visibility) > 0
}

// hexPrefix tells whether v can name an object: 7 to 64 hex characters.
func hexPrefix(v string) bool {
	return len(v) >= 7 && len(v) <= 64 && strings.Trim(v, "0123456789abcdef") == ""
}

// any reports whether no value was given or one of them matches.
func anyOf[T any](values []T, match func(T) bool) bool {
	return len(values) == 0 || slices.ContainsFunc(values, match)
}

// matchFields filters one log record (see logFields).
func (f *commitFilters) matchFields(r []string) bool {
	an, ae, cn, ce := strings.ToLower(r[3]), strings.ToLower(r[4]), strings.ToLower(r[6]), strings.ToLower(r[7])
	in := func(at string) func(span) bool {
		t := parseUnix(at)
		return func(s span) bool { return s.ok && t >= s.from && t < s.to }
	}
	object := func(ids ...string) func(string) bool {
		return func(v string) bool {
			return hexPrefix(v) && slices.ContainsFunc(ids, func(id string) bool { return strings.HasPrefix(id, v) })
		}
	}
	parents := strings.Fields(r[1])
	return anyOf(f.authors, func(p person) bool { return p.is(an, ae) }) &&
		anyOf(f.committers, func(p person) bool { return p.is(cn, ce) }) &&
		anyOf(f.authorNames, func(v string) bool { return strings.Contains(an, v) }) &&
		anyOf(f.committerNames, func(v string) bool { return strings.Contains(cn, v) }) &&
		anyOf(f.authorEmails, func(v string) bool { return ae == v }) &&
		anyOf(f.committerEmails, func(v string) bool { return ce == v }) &&
		anyOf(f.authorDates, in(r[5])) && anyOf(f.committerDates, in(r[8])) &&
		anyOf(f.merge, func(v string) bool { return v == "true" && len(parents) > 1 || v == "false" && len(parents) <= 1 }) &&
		anyOf(f.hashes, object(r[0])) && anyOf(f.parents, object(parents...)) && anyOf(f.trees, object(r[2]))
}

// resolveLogins adds the activated addresses of the users that author: and committer: name.
func (f *commitFilters) resolveLogins(ctx context.Context) error {
	for _, list := range [][]person{f.authors, f.committers} {
		for i := range list {
			u, err := user_model.GetUserByName(ctx, list[i].value)
			if user_model.IsErrUserNotExist(err) {
				continue
			} else if err != nil {
				return err
			}
			addresses, err := user_model.GetEmailAddresses(ctx, u.ID)
			if err != nil {
				return err
			}
			for _, a := range addresses {
				if a.IsActivated {
					list[i].emails = append(list[i].emails, a.LowerEmail)
				}
			}
		}
	}
	return nil
}

// visible applies is: to the effective visibility of the repository.
func (f *commitFilters) visible(ctx context.Context, repo *repo_model.Repository) (bool, error) {
	if len(f.visibility) == 0 {
		return true, nil
	}
	if err := repo.LoadOwner(ctx); err != nil {
		return false, err
	}
	level, err := slithub_repovisibility_model.Of(ctx, repo.ID, repo.IsPrivate, repo.Owner.Visibility)
	return slices.Contains(f.visibility, string(level)), err
}

// HasCommitQualifier tells whether the repository commit search takes the qualifier path (SA-21). A text the results
// view would refuse stays on the base path.
func HasCommitQualifier(text string) bool {
	if strings.ContainsRune(text, 0) || !utf8.ValidString(text) || utf8.RuneCountInString(text) > MaxQueryChars {
		return false
	}
	q := ParseCommitQuery(text)
	return q.filters.active()
}
