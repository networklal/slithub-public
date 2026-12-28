// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package approval // slithub: BR-CR-04-020

import (
	"strings"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPageActionsOutdated(t *testing.T) {
	issue, _ := prepare(t)
	ctx := t.Context()
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	require.NoError(t, db.Insert(ctx, &issues_model.Review{Type: issues_model.ReviewTypeApprove, ReviewerID: doer.ID, IssueID: issue.ID, CommitID: strings.Repeat("1", 40)}))
	a, err := PageActions(ctx, doer, issue, nil, "head")
	require.NoError(t, err)
	require.NotNil(t, a)
	assert.True(t, a.Approve, "the approval of another commit does not count")
	assert.True(t, a.Revoke)
}
