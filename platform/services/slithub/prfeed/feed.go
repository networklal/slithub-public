// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package prfeed builds the feed of a change request list (BR-CR-01-021 Rule 4, W18-CR01b D6).
package prfeed

import (
	"context"
	"fmt"
	"time"

	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"

	"github.com/gorilla/feeds"
)

// PullsFeed holds one item per change request, in the order given. Poster and repository must be loaded.
// No Markdown is rendered into it (SEC-27).
func PullsFeed(ctx context.Context, repo *repo_model.Repository, issues issues_model.IssueList, link string) *feeds.Feed {
	feed := &feeds.Feed{
		Title:   repo.FullName() + ": pull requests",
		Link:    &feeds.Link{Href: link},
		Created: time.Now(),
	}
	for _, issue := range issues {
		url := issue.HTMLURL(ctx)
		feed.Add(&feeds.Item{
			Id:          url,
			Title:       issue.Title,
			Link:        &feeds.Link{Href: url},
			Author:      &feeds.Author{Name: issue.Poster.GetDisplayName()},
			Created:     issue.CreatedUnix.AsTime(),
			Description: fmt.Sprintf("%s#%d", repo.FullName(), issue.Index),
		})
	}
	return feed
}
