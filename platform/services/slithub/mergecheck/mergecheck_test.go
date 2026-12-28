// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergecheck

import (
	"testing"

	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	slithub_setting "gitea.dev/services/slithub/setting"

	_ "gitea.dev/models"
	_ "gitea.dev/models/actions"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func TestEvaluate(t *testing.T) {
	for _, c := range []struct {
		states []string
		skips  bool
		want   string
	}{
		{nil, false, CodeNone},
		{[]string{"pending"}, false, CodeIncomplete},
		{[]string{"queued"}, false, CodeIncomplete},
		{[]string{"failure"}, false, CodeFailed},
		{[]string{"error"}, false, CodeFailed},
		{[]string{"cancelled"}, false, CodeFailed},
		{[]string{"skipped"}, false, CodeSkipped},
		{[]string{"skipped"}, true, ""},
		{[]string{"success", "skipped"}, false, ""},
		{[]string{"neutral"}, false, ""},
		{[]string{"success"}, false, ""},
		{[]string{"pending", "failure"}, false, CodeFailed},
		{[]string{"pending", "success"}, false, CodeIncomplete},
		{[]string{"pending", "skipped"}, false, CodeIncomplete},
	} {
		assert.Equal(t, c.want, evaluate(c.states, c.skips), "%v %v", c.states, c.skips)
	}
}

// chain loads the groups g / s / t.
func chain(t *testing.T, g, s, sub int64) {
	grouptree.Replace([]grouptree.Node{
		{OrgID: s, ParentID: g, Segment: "s", Depth: 2},
		{OrgID: sub, ParentID: s, Segment: "t", Depth: 3},
	}, map[int64]string{g: "g"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
}

func TestRoot(t *testing.T) {
	chain(t, 1, 12, 13)
	assert.EqualValues(t, 1, Root(13))
	assert.EqualValues(t, 1, Root(12))
	assert.EqualValues(t, 1, Root(1))
	assert.EqualValues(t, 2, Root(2))
}

func on(t *testing.T, ids ...int64) {
	var vs []registry.Value
	for _, id := range ids {
		vs = append(vs, registry.Value{ScopeKind: registry.ScopeOrg, ScopeID: id, Key: registry.KeyMergePipelineRequired, Value: true})
	}
	registry.Replace(vs)
	t.Cleanup(func() { registry.Replace(nil) })
}

func TestRootRowOnly(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	chain(t, 3, 17, 19)
	repo := &repo_model.Repository{ID: 1, OwnerID: 19, Owner: unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 19})}
	for _, c := range []struct {
		rows []int64
		want bool
	}{{[]int64{17}, false}, {[]int64{19}, false}, {[]int64{3}, true}} {
		on(t, c.rows...)
		required, _, root, err := Policy(t.Context(), repo)
		require.NoError(t, err)
		assert.EqualValues(t, 3, root.ID)
		assert.Equal(t, c.want, required, "rows at %v", c.rows)
	}
}

func request(t *testing.T, repoID int64) *issues_model.PullRequest {
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repoID})
	return &issues_model.PullRequest{Issue: &issues_model.Issue{}, BaseRepoID: repo.ID, BaseRepo: repo, HeadRepoID: repo.ID, HeadRepo: repo, HeadBranch: "no-such-branch"}
}

func TestUserRepoUngoverned(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	on(t, 2)
	assert.Empty(t, Refusal(t.Context(), request(t, 1)))
}

func TestRefusalFailsClosed(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	on(t, 3)
	assert.Equal(t, CodeUnreadable, Refusal(t.Context(), request(t, 3)), "missing head branch")

	gone := request(t, 3)
	gone.HeadRepo, gone.HeadRepoID = nil, 999999
	assert.Equal(t, CodeUnreadable, Refusal(t.Context(), gone), "deleted head project")

	merged := request(t, 3)
	merged.HasMerged = true
	assert.Empty(t, Refusal(t.Context(), merged))

	closed := request(t, 3)
	closed.Issue.IsClosed = true
	assert.Empty(t, Refusal(t.Context(), closed))
}

func TestRootScopeMatchesSetting(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	assert.Equal(t, slithub_setting.ScopeOfOrg(org), rootScope(org.ID))
}
