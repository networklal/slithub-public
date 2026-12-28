// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credential

import (
	"context"
	"fmt"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	slithub_placeholder "gitea.dev/services/slithub/placeholder"

	"github.com/stretchr/testify/require"
)

// stopped is a context that ends after the query of the loop.
type stopped struct{ context.Context }

func (stopped) Err() error { return context.Canceled }

// TestCleanupOrphanPlaceholders: a placeholder of a deleted organisation goes, unless it is the author of something
// (BR-ORG-01-028, BR-MIG-04-001).
func TestCleanupOrphanPlaceholders(t *testing.T) {
	prepare(t)
	t.Cleanup(test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.org"))
	const goneOrg = int64(999999)
	gone := &organization.Organization{ID: goneOrg, Type: user_model.UserTypeOrganization}
	living := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	sourceID := int64(700)
	create := func(org *organization.Organization) int64 {
		sourceID++
		m, err := slithub_placeholder.NewMapper(t.Context(), org.AsUser(), "src.example.org", "github", nil)
		require.NoError(t, err)
		id, err := m.UserID(t.Context(), sourceID, fmt.Sprintf("source%d", sourceID))
		require.NoError(t, err)
		row := unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Placeholder{UserID: id})
		require.NoError(t, db.Insert(t.Context(), &slithub_placeholder_model.Membership{PlaceholderID: row.ID, RepoID: 1, AccessMode: 1}))
		return id
	}
	empty, reviewGone := create(gone), create(gone)
	poster, reactor, reviewer, commenter, publisher, kept := create(gone), create(gone), create(gone), create(gone), create(gone), create(living)
	for _, bean := range []any{
		&issues_model.Issue{RepoID: 1, Index: 900, PosterID: poster, Title: "kept"},
		&issues_model.Reaction{IssueID: 1, UserID: reactor, Type: "+1"},
		&issues_model.Review{IssueID: 999999, ReviewerID: reviewGone},
		&issues_model.Review{IssueID: 1, ReviewerID: reviewer},
		&issues_model.Comment{IssueID: 1, PosterID: commenter},
		&repo_model.Release{RepoID: 1, TagName: "w19", LowerTagName: "w19", PublisherID: publisher},
	} {
		require.NoError(t, db.Insert(t.Context(), bean))
	}

	require.IsType(t, db.ErrCancelled{}, deleteOrphanPlaceholders(stopped{t.Context()}))
	unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: empty})
	require.NoError(t, Cleanup(t.Context(), load(t, 1)))
	for _, id := range []int64{empty, reviewGone} {
		unittest.AssertNotExistsBean(t, &user_model.User{ID: id})
		unittest.AssertNotExistsBean(t, &slithub_placeholder_model.Placeholder{UserID: id})
	}
	for _, id := range []int64{poster, reactor, reviewer, commenter, publisher, kept} {
		unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
		unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Placeholder{UserID: id})
	}
	unittest.AssertCount(t, &slithub_placeholder_model.Membership{}, 6)
}
