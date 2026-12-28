// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package graphql // slithub: BR-IAM-03-008

import (
	"context"
	"errors"
	"testing"

	repo_model "gitea.dev/models/repo"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	gqlgo "github.com/graph-gophers/graphql-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func gqlCode(t *testing.T, err error) string {
	var g *gqlError
	require.ErrorAs(t, err, &g)
	return g.code
}

// TestCreateIssueGate (contract X13 4.1): the repository lookup, Readable and the SSO check fail closed in that order.
func TestCreateIssueGate(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	user28 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 28})
	repo3 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})

	t.Run("BR-IAM-03-008 GraphQL createIssue refuses when the repository lookup fails", func(t *testing.T) {
		err := gateRepo(ctx, &caller{doer: user2}, false, nil, errors.New("db down"))
		assert.Equal(t, errInternal, err)
	})

	t.Run("BR-IAM-03-008 GraphQL createIssue on an unreadable repository of an enforcing organisation answers not found, not forbidden", func(t *testing.T) {
		require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, 3, 1))
		slithub_ssoenforce_model.ResetCache()
		t.Cleanup(func() {
			_ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), 3)
			slithub_ssoenforce_model.ResetCache()
		})
		assert.Equal(t, codeNotFound, gqlCode(t, createIssueGate(ctx, &caller{doer: user28}, false, repo3.ID)))
		err := createIssueGate(ctx, &caller{doer: user2}, false, repo3.ID)
		assert.Equal(t, codeForbidden, gqlCode(t, err), "control: a readable repository answers the SSO refusal")
		assert.Contains(t, err.Error(), "sso: rule sso_enforce")
	})
}

// TestGraphQLCreateIssueRefusesAuditor: an auditor-class user on a repository readable through the class (private
// repository 2) gets FORBIDDEN (BR-IAM-04-026).
func TestGraphQLCreateIssueRefusesAuditor(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, 4, true))
	t.Cleanup(func() { _ = slithub_userclass_model.SetAuditorRow(context.Background(), 4, false) })
	user4 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	ctx = context.WithValue(ctx, callerKey{}, &caller{doer: user4})
	_, err := (&rootResolver{}).CreateIssue(ctx, struct{ Input createIssueInput }{createIssueInput{RepositoryID: gqlgo.ID("2"), Title: "x13"}})
	assert.Equal(t, codeForbidden, gqlCode(t, err))
	assert.Contains(t, err.Error(), "auditors")
}
