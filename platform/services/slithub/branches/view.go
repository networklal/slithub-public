// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package branches holds the branch views of the branch list and the delete-merged call (contract W18-REPO03a D1,
// D7, BR-REPO-03-001, BR-REPO-03-040).
package branches

import (
	"time"

	git_model "gitea.dev/models/git"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/slithub/registry"

	"xorm.io/builder"
)

// View is one view of the branch list.
type View string

const (
	ViewAll    View = "all"
	ViewYours  View = "yours"
	ViewActive View = "active"
	ViewStale  View = "stale"
)

// ParseView maps the view query parameter to a View; an unknown or empty value is ViewAll.
func ParseView(s string) View {
	switch v := View(s); v {
	case ViewYours, ViewActive, ViewStale:
		return v
	}
	return ViewAll
}

// Filter returns the option change of the view. The period is read now (R9). The default view changes nothing.
func Filter(view View, doer *user_model.User, now time.Time) func(*git_model.FindBranchOptions) {
	return func(o *git_model.FindBranchOptions) {
		if view == ViewAll {
			return
		}
		o.IsDeletedBranch = optional.Some(false)
		months := int(registry.Int(registry.KeyBranchesStaleMonths, registry.Scope{Kind: registry.ScopeInstance}))
		cut := now.AddDate(0, -months, 0).Unix()
		switch view {
		case ViewYours:
			if doer == nil {
				o.SlithubCond = builder.Expr("1 = 0")
			} else {
				o.SlithubCond = builder.Eq{"pusher_id": doer.ID}
			}
		case ViewActive:
			o.SlithubCond = builder.Gte{"commit_time": cut}
		case ViewStale:
			o.SlithubCond = builder.Lt{"commit_time": cut}
			o.OrderBy = "commit_time ASC, name ASC"
		}
	}
}
