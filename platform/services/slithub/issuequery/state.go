// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuequery

import (
	"context"
	"slices"

	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/modules/optional"
)

// stateOf reports the state a token sets: true is closed (SR-7).
func stateOf(t token) (closed, sets bool) {
	switch {
	case t.key == "closed" || t.key == "merged":
		return true, true
	case t.key == "state", t.key == "is" && (t.value == "open" || t.value == "closed" || t.value == "merged"):
		return t.value != "open", true
	}
	return false, false
}

// ImpliedState is the state the list shows, true for closed; the last state token wins.
func (q Query) ImpliedState() (state optional.Option[bool]) {
	for _, t := range q.tokens {
		if closed, sets := stateOf(t); sets {
			state = optional.Some(closed)
		}
	}
	return state
}

// WidensArchived tells whether the query asks for items of archived repositories.
func (q Query) WidensArchived() bool {
	return slices.Contains(q.values("is"), "archived") || slices.Contains(q.values("archived"), "true")
}

// WidenArchived adds the archived repositories to a dashboard that hides them, when the query asks for them (SR-9).
// The repository set is read again with the same options, only Archived unset.
func WidenArchived(ctx context.Context, q Query, repoOpts repo_model.SearchRepoOptions, opts *issues_model.IssuesOptions) error {
	if !q.WidensArchived() {
		return nil
	}
	repoOpts.Archived = optional.None[bool]()
	ids, _, err := repo_model.SearchRepositoryIDs(ctx, repoOpts)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		ids = []int64{0} // never every repository
	}
	opts.RepoIDs, opts.IsArchived = ids, optional.None[bool]()
	return nil
}
