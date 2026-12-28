// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package search

import (
	"context"
	"strings"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"

	"xorm.io/builder"
)

func never() builder.Cond { return builder.Expr("1 = 0") }

// RepoCond is the repository set of a scope for doer and a unit (unit 0: any). Every type that reads repository
// data starts from it (SEC-10).
func RepoCond(s *Scope, doer *user_model.User, u unit.Type) builder.Cond {
	cond := slithub_repodeletion_model.NotPendingCond("`repository`.id")
	if s.Kind == Repo {
		return cond.And(builder.Eq{"`repository`.id": s.Repo.ID})
	}
	cond = cond.And(repo_model.AccessibleRepositoryCondition(doer, u))
	if u != unit.TypeInvalid {
		cond = cond.And(builder.In("`repository`.id", builder.Select("repo_id").From("repo_unit").Where(builder.Eq{"type": u})))
	}
	if s.Kind == Group {
		if len(s.OwnerIDs) == 0 {
			return never()
		}
		cond = cond.And(builder.In("`repository`.owner_id", s.OwnerIDs))
	}
	if s.OwnerFilter {
		if len(s.VisibleOwners) == 0 {
			return never()
		}
		cond = cond.And(builder.In("`repository`.owner_id", s.VisibleOwners))
	}
	return cond
}

// repoIDs reads the IDs of the repositories cond selects. An empty result must never reach a search backend, where
// it means "every repository" (SA-34).
func repoIDs(ctx context.Context, cond builder.Cond) ([]int64, error) {
	ids := []int64{}
	return ids, db.GetEngine(ctx).Table("repository").Cols("id").Where(cond).Find(&ids)
}

// ScopeTokens are the repo:, user: and org: values of a query.
type ScopeTokens struct{ Repos, Users, Orgs []string }

func (t ScopeTokens) empty() bool { return len(t.Repos)+len(t.Users)+len(t.Orgs) == 0 }

// cond is the union of the tokens, nil without any. It only narrows a readable set.
func (t ScopeTokens) cond(ctx context.Context) (builder.Cond, error) {
	if t.empty() {
		return nil, nil
	}
	var owners, repos []int64
	owner := func(name string) (*user_model.User, error) {
		u, err := user_model.GetUserByName(ctx, name)
		if user_model.IsErrUserNotExist(err) {
			return nil, nil
		}
		return u, err
	}
	for _, full := range t.Repos {
		ownerName, repoName, ok := strings.Cut(full, "/")
		if !ok || repoName == "" {
			continue
		}
		u, err := owner(ownerName)
		if err != nil {
			return nil, err
		} else if u == nil {
			continue
		}
		repo, err := repo_model.GetRepositoryByName(ctx, u.ID, repoName)
		if repo_model.IsErrRepoNotExist(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		repos = append(repos, repo.ID)
	}
	for isOrg, names := range map[bool][]string{false: t.Users, true: t.Orgs} {
		for _, name := range names {
			u, err := owner(name)
			if err != nil {
				return nil, err
			}
			if u != nil && u.IsOrganization() == isOrg {
				owners = append(owners, u.ID)
			}
		}
	}
	cond := builder.NewCond()
	if len(repos) > 0 {
		cond = cond.Or(builder.In("`repository`.id", repos))
	}
	if len(owners) > 0 {
		cond = cond.Or(builder.In("`repository`.owner_id", owners))
	}
	if !cond.IsValid() {
		return never(), nil
	}
	return cond, nil
}
