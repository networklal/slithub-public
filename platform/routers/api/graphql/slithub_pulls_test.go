// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package graphql // slithub: BR-CR-09-008

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web/middleware"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPullRequestFieldCount: a field added to PullRequest must raise the cost of a listed node.
func TestPullRequestFieldCount(t *testing.T) {
	block := regexp.MustCompile(`(?s)\ntype PullRequest \{\r?\n(.*?)\}`).FindStringSubmatch(sdl)
	require.NotNil(t, block)
	fields := 0
	for line := range strings.Lines(block[1]) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, `"`) {
			fields++
		}
	}
	assert.Equal(t, pullRequestFields, fields)
}

func TestPullRequestsCost(t *testing.T) {
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyGraphqlMaxCost, Value: int64(40)}})
	t.Cleanup(func() { registry.Replace(nil) })
	defer test.MockVariableValue(&setting.API.MaxResponseItems, 50)()
	refused := func(c *caller, first int, after *string, rule string) {
		_, err := pullRequestsPage(c, int32(first), after)
		if assert.Error(t, err) {
			assert.Equal(t, codeUnprocessable, gqlCode(t, err))
			assert.Contains(t, err.Error(), rule)
		}
	}
	refused(&caller{}, 0, nil, "rule range")
	refused(&caller{}, 51, nil, "rule page_size")
	refused(&caller{}, 5, nil, "rule max_cost: list cost 50 exceeds 40")
	for _, bad := range []string{"x", "0", "-1", strconv.FormatInt(1<<40, 10)} {
		refused(&caller{}, 1, &bad, "rule cursor")
	}
	c := &caller{}
	page, err := pullRequestsPage(c, 2, nil)
	require.NoError(t, err)
	assert.Equal(t, 1, page)
	cursor := "1"
	page, err = pullRequestsPage(c, 2, &cursor)
	require.NoError(t, err)
	assert.Equal(t, 2, page)
	refused(c, 1, nil, "rule max_cost: list cost 50 exceeds 40")
}

func TestGateRepoPending(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	c := &caller{doer: unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})}
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	require.NoError(t, gateRepo(ctx, c, false, repo, nil))
	require.NoError(t, slithub_repodeletion_model.Insert(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: repo.ID, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))
	assert.Equal(t, codeNotFound, gqlCode(t, gateRepo(ctx, c, false, repo, nil)))
}

func TestGateRepoTwoFactor(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	c := &caller{doer: doer}
	require.NoError(t, gateRepo(ctx, c, false, repo, nil), "not enforced")

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorRequired, Value: registry.TwofactorAll}})
	t.Cleanup(func() { registry.Replace(nil) })
	assert.Equal(t, codeNotFound, gqlCode(t, gateRepo(ctx, c, false, repo, nil)))
	query := context.WithValue(ctx, callerKey{}, c)
	got, err := (&rootResolver{}).Repository(query, struct{ Owner, Name string }{"user2", "repo1"})
	require.NoError(t, err)
	assert.Nil(t, got)

	require.NoError(t, db.Insert(ctx, &auth_model.TwoFactor{UID: doer.ID}))
	require.NoError(t, gateRepo(ctx, c, false, repo, nil), "enforced with a factor")
}

// TestGraphQLTokenTypePolicy (008-P1): GraphQL applies token_policy.<type> as REST repoAssignment does.
func TestGraphQLTokenTypePolicy(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	public := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	private := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})
	token := &auth_model.AccessToken{UID: doer.ID, Name: "cr09-policy", Scope: "write:repository"}
	require.NoError(t, auth_model.NewAccessToken(ctx, token))
	c := &caller{doer: doer, data: map[string]any{middleware.ContextDataKeyAuthCredential: "access-token:" + strconv.FormatInt(token.ID, 10)}}
	query := func(repo *repo_model.Repository) (*repositoryResolver, error) {
		return (&rootResolver{}).Repository(context.WithValue(ctx, callerKey{}, c), struct{ Owner, Name string }{doer.Name, repo.Name})
	}
	registry.Replace(nil)
	for _, repo := range []*repo_model.Repository{public, private} {
		require.NoError(t, gateRepo(ctx, c, false, repo, nil), "no policy")
		got, err := query(repo)
		require.NoError(t, err)
		require.NotNil(t, got)
	}

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: "token_policy.personal", Value: registry.TokenPolicyBlocked}})
	t.Cleanup(func() { registry.Replace(nil) })
	for _, repo := range []*repo_model.Repository{public, private} {
		assert.Equal(t, codeForbidden, gqlCode(t, gateRepo(ctx, c, false, repo, nil)), "write %s", repo.Name)
	}
	_, err := query(private)
	assert.Equal(t, codeForbidden, gqlCode(t, err), "private read")
	got, err := query(public)
	require.NoError(t, err)
	assert.NotNil(t, got, "public read")
}

// TestUpdatePullRequestBranchPendingHead: the gate covers the base project only; a head project pending deletion is
// refused before the branch is touched.
func TestUpdatePullRequestBranchPendingHead(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	_, err := db.GetEngine(ctx).ID(int64(2)).Cols("head_repo_id").Update(&issues_model.PullRequest{HeadRepoID: 2})
	require.NoError(t, err)
	update := func() error {
		_, err := (&rootResolver{}).UpdatePullRequestBranch(context.WithValue(ctx, callerKey{}, &caller{doer: doer}),
			struct{ Input updatePullRequestBranchInput }{updatePullRequestBranchInput{PullRequestID: "2"}})
		return err
	}
	err = update()
	require.Error(t, err)
	assert.NotEqual(t, pullNotFound, err.Error(), "control")
	require.NoError(t, slithub_repodeletion_model.Insert(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: 2, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))
	assert.EqualError(t, update(), pullNotFound)
}
