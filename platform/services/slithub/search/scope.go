// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package search is the instance-wide search of the results view /-/search (15-SEARCH-01, W18-SEARCH01a).
package search

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_group_model "gitea.dev/models/slithub/group"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	user_model "gitea.dev/models/user"
)

// Kind is the breadth of a scope.
type Kind int

// The three scopes.
const (
	Instance Kind = iota
	Group
	Repo
)

// ErrScopeNotFound answers an unknown, malformed and unreadable scope alike (SA-6).
var ErrScopeNotFound = errors.New("search scope not found")

// Scope is what a search covers.
type Scope struct {
	Kind     Kind
	Repo     *repo_model.Repository
	Org      *user_model.User
	Perm     access_model.Permission // Kind Repo
	OwnerIDs []int64                 // Kind Group: the group and its visible subgroups

	OwnerFilter   bool
	VisibleOwners []int64
}

// Value is the scope parameter of s.
func (s *Scope) Value() string {
	switch s.Kind {
	case Repo:
		return "repo:" + strconv.FormatInt(s.Repo.ID, 10)
	case Group:
		return "group:" + strconv.FormatInt(s.Org.ID, 10)
	}
	return ""
}

// GroupVisible reports whether doer may name owner as a group scope.
func GroupVisible(ctx context.Context, owner, doer *user_model.User) bool {
	return organization.HasOrgOrUserVisible(ctx, owner, doer) || slithub_userclass_model.AuditorMayRead(ctx, doer)
}

// ParseScope reads the scope parameter for doer.
func ParseScope(ctx context.Context, doer *user_model.User, raw string) (*Scope, error) {
	if raw == "" {
		return &Scope{Kind: Instance}, nil
	}
	kind, value, _ := strings.Cut(raw, ":")
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil || id <= 0 {
		return nil, ErrScopeNotFound
	}
	switch kind {
	case "repo":
		repo, err := repo_model.GetRepositoryByID(ctx, id)
		if repo_model.IsErrRepoNotExist(err) {
			return nil, ErrScopeNotFound
		} else if err != nil {
			return nil, err
		}
		if pending, err := slithub_repodeletion_model.IsPending(ctx, id); err != nil {
			return nil, err
		} else if pending {
			return nil, ErrScopeNotFound
		}
		if err := repo.LoadOwner(ctx); err != nil {
			return nil, err
		}
		perm, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
		if err != nil {
			return nil, err
		}
		if !perm.HasAnyUnitAccessOrPublicAccess() {
			return nil, ErrScopeNotFound
		}
		return &Scope{Kind: Repo, Repo: repo, Perm: perm}, nil
	case "group":
		org, err := user_model.GetUserByID(ctx, id)
		if user_model.IsErrUserNotExist(err) {
			return nil, ErrScopeNotFound
		} else if err != nil {
			return nil, err
		}
		if !org.IsOrganization() || !GroupVisible(ctx, org, doer) {
			return nil, ErrScopeNotFound
		}
		ids, err := slithub_group_model.SubtreeIDs(ctx, org.ID)
		if err != nil {
			return nil, err
		}
		s := &Scope{Kind: Group, Org: org, OwnerIDs: []int64{org.ID}}
		for _, sub := range ids[1:] {
			u, err := user_model.GetUserByID(ctx, sub)
			if user_model.IsErrUserNotExist(err) {
				continue
			} else if err != nil {
				return nil, err
			}
			if GroupVisible(ctx, u, doer) {
				s.OwnerIDs = append(s.OwnerIDs, sub)
			}
		}
		return s, nil
	}
	return nil, ErrScopeNotFound
}

// DropHidden leaves out the owners hide names (SA-38). The visible owners are named, so an owner that was never
// looked at stays out. A repository scope is checked by the caller's scope gate.
func (s *Scope) DropHidden(ctx context.Context, doer *user_model.User, hide func(ownerID int64) bool) error {
	if hide == nil || s.Kind == Repo {
		return nil
	}
	var owners []int64
	if err := db.GetEngine(ctx).Table("repository").Where(RepoCond(s, doer, 0)).Distinct("owner_id").Find(&owners); err != nil {
		return err
	}
	s.VisibleOwners = slices.DeleteFunc(owners, hide)
	s.OwnerIDs = slices.DeleteFunc(s.OwnerIDs, hide)
	s.OwnerFilter = true
	return nil
}
