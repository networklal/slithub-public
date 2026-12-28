// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issues_test

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGrantedApprovalsAuthor: the poster's official approval counts only while author approval is allowed
// (contract W18-CR04a D8, RA-13); other reviewers count in both cases.
func TestGrantedApprovalsAuthor(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 1}) // issue 2, poster 1, repository 1
	pb := &git_model.ProtectedBranch{RequiredApprovals: 1}
	for _, r := range []*issues_model.Review{
		{Type: issues_model.ReviewTypeApprove, ReviewerID: 1, IssueID: pr.IssueID, Official: true}, // the poster
		{Type: issues_model.ReviewTypeApprove, ReviewerID: 2, IssueID: pr.IssueID, Official: true},
	} {
		require.NoError(t, db.Insert(ctx, r))
	}

	registry.Replace(nil) // default: prevented
	assert.EqualValues(t, 1, issues_model.GetGrantedApprovalsCount(ctx, pb, pr), "the author's approval does not count")

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: 1, Key: registry.KeyApprovalsPreventAuthor, Value: false}})
	assert.EqualValues(t, 2, issues_model.GetGrantedApprovalsCount(ctx, pb, pr), "allowed: both count")

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: 1, Key: registry.KeyApprovalsPreventAuthor, Value: true}})
	assert.EqualValues(t, 1, issues_model.GetGrantedApprovalsCount(ctx, pb, pr), "prevention on again")

	// a transaction context shares one session between the count and the scope reads of the switch
	require.NoError(t, db.WithTx(ctx, func(ctx context.Context) error {
		assert.EqualValues(t, 1, issues_model.GetGrantedApprovalsCount(ctx, pb, pr), "inside a transaction")
		return nil
	}))
}

// TestGrantedApprovalsNoIssue (SEC-W18e, X18b Y-9): an approval counts nothing when the issue of the change request
// cannot be loaded (fail closed); with a loadable issue the same approval counts.
func TestGrantedApprovalsNoIssue(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	const noIssue = int64(999999)
	pb := &git_model.ProtectedBranch{RequiredApprovals: 1}
	require.NoError(t, db.Insert(ctx, &issues_model.Review{Type: issues_model.ReviewTypeApprove, ReviewerID: 2, IssueID: noIssue, Official: true}))
	assert.Zero(t, issues_model.GetGrantedApprovalsCount(ctx, pb, &issues_model.PullRequest{IssueID: noIssue}))

	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 1}) // issue 2, poster 1
	require.NoError(t, db.Insert(ctx, &issues_model.Review{Type: issues_model.ReviewTypeApprove, ReviewerID: 2, IssueID: pr.IssueID, Official: true}))
	assert.EqualValues(t, 1, issues_model.GetGrantedApprovalsCount(ctx, pb, pr))
}
