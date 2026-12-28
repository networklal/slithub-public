// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package search

import (
	"slices"

	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
)

// The type keys of SA-7.
const (
	TypeRepositories = "repositories"
	TypeCode         = "code"
	TypeIssues       = "issues"
	TypePulls        = "pulls"
	TypeCommits      = "commits"
	TypeUsers        = "users"
	TypeTopics       = "topics"
	TypePackages     = "packages"
	TypeDiscussions  = "discussions"
	TypeComments     = "comments"
	TypeWikis        = "wikis"
	TypeMilestones   = "milestones"
)

// Types lists the types a scope offers doer, in tab order.
func Types(s *Scope, doer *user_model.User) []string {
	var all []string
	switch s.Kind {
	case Repo:
		all = []string{TypeCode, TypeIssues, TypePulls, TypeCommits, TypeDiscussions, TypeComments, TypeWikis, TypeMilestones}
	case Group:
		all = []string{TypeRepositories, TypeCode, TypeIssues, TypePulls, TypeCommits, TypePackages}
	default:
		all = []string{TypeRepositories, TypeCode, TypeIssues, TypePulls, TypeCommits, TypeUsers, TypeTopics}
	}
	// a unit switched off for the instance is offered nowhere; at repository scope the doer must also read it
	has := func(units ...unit.Type) bool {
		return slices.ContainsFunc(units, func(u unit.Type) bool {
			return !u.UnitGlobalDisabled() && (s.Kind != Repo || s.Perm.CanRead(u))
		})
	}
	return slices.DeleteFunc(all, func(t string) bool {
		switch t {
		case TypeCode:
			if doer == nil { // BR-SEARCH-05-003: always required, at every scope
				return true
			}
			if s.Kind != Repo && (!setting.Indexer.RepoIndexerEnabled ||
				(s.Kind == Instance && setting.Service.Explore.DisableCodePage)) {
				return true
			}
			return !has(unit.TypeCode)
		case TypeCommits:
			return !has(unit.TypeCode)
		case TypeIssues:
			return !has(unit.TypeIssues)
		case TypePulls, TypeDiscussions:
			return !has(unit.TypePullRequests)
		case TypeComments, TypeMilestones:
			return !has(unit.TypeIssues, unit.TypePullRequests)
		case TypeWikis:
			return !has(unit.TypeWiki)
		case TypeUsers:
			return setting.Service.Explore.DisableUsersPage
		case TypePackages:
			return !setting.Packages.Enabled
		}
		return false
	})
}

// Pick is raw when types offers it, else the first type (SA-7).
func Pick(types []string, raw string) string {
	if slices.Contains(types, raw) || len(types) == 0 {
		return raw
	}
	return types[0]
}
