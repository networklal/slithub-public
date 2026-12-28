// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package todo

import (
	"context"
	"sort"
	"strings"

	activities_model "gitea.dev/models/activities"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
)

// List is the to-do list page of a user: one visible value serves the count, the rows and the repository selector
// (A-379 item 6). A repository filter that does not resolve to an accessible repository gives an empty list.
type List struct {
	base  db.FindOptions
	empty bool
	// Repos are the full names offered by the filter; Repo is the selected one.
	Repos []string
	Repo  string
}

// NewList builds the list of the doer for statuses and the repository filter repoName ("owner/name", may be empty).
// visible limits the options to the notifications of visible owners (the web boundary passes
// ssoenforce.VisibleNotifications, BR-IAM-03-008).
func NewList(ctx context.Context, doer *user_model.User, visible func(activities_model.FindNotificationOptions) db.FindOptions, statuses []activities_model.NotificationStatus, repoName string) (*List, error) {
	l := &List{}
	opts := activities_model.FindNotificationOptions{UserID: doer.ID, Status: statuses}
	all := visible(opts)
	ids, err := RepoIDs(ctx, NotPending(all))
	if err != nil {
		return nil, err
	}
	repos, err := repo_model.GetRepositoriesMapByIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, r := range repos {
		if ok, err := ReadableRepo(ctx, doer, r); err != nil {
			return nil, err
		} else if ok != nil {
			l.Repos = append(l.Repos, r.FullName())
		}
	}
	sort.Strings(l.Repos)
	l.base = all
	if repoName == "" {
		return l, nil
	}
	owner, name, found := strings.Cut(repoName, "/")
	if !found || strings.Contains(name, "/") {
		l.empty = true
		return l, nil
	}
	repo, err := repo_model.GetRepositoryByOwnerAndName(ctx, owner, name)
	if err != nil && !repo_model.IsErrRepoNotExist(err) && !user_model.IsErrUserNotExist(err) {
		return nil, err
	}
	if err == nil {
		repo, err = ReadableRepo(ctx, doer, repo)
		if err != nil {
			return nil, err
		}
	}
	if repo == nil {
		l.empty = true
		return l, nil
	}
	l.Repo = repo.FullName()
	opts.RepoID = repo.ID
	l.base = visible(opts)
	return l, nil
}

// Count is the number of the rows of the list.
func (l *List) Count(ctx context.Context) (int64, error) {
	if l.empty {
		return 0, nil
	}
	return db.Count[activities_model.Notification](ctx, NotPending(l.base))
}

// Find is one page of the rows of the list, latest update first.
func (l *List) Find(ctx context.Context, page, size int) ([]*activities_model.Notification, error) {
	if l.empty {
		return nil, nil
	}
	return db.Find[activities_model.Notification](ctx, NotPendingPage(l.base, page, size))
}
