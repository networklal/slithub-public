// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package rulesuite

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	rulesuite_model "gitea.dev/models/slithub/rulesuite"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(rulesuite_model.Suite))
	require.NoError(t, err)
}

func rows(t *testing.T, repoID int64) []*rulesuite_model.Suite {
	var res []*rulesuite_model.Suite
	require.NoError(t, db.GetEngine(t.Context()).Where("repo_id = ?", repoID).OrderBy("id").Find(&res))
	return res
}

func start(merge bool, prID int64) *Suite {
	return Start(context.Background(), 1, rulesuite_model.KindBranch, 7, "main", git.RefName("refs/heads/main"), "aaa", "bbb", &user_model.User{ID: 2}, merge, prID)
}

func results(t *testing.T) []string {
	var res []string
	for _, r := range rows(t, 1) {
		res = append(res, r.Result)
	}
	return res
}

func TestFinish(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	list := func(reasons ...string) func(context.Context, *issues_model.PullRequest) ([]string, error) {
		return func(context.Context, *issues_model.PullRequest) ([]string, error) { return reasons, nil }
	}
	called := false
	spy := func(context.Context, *issues_model.PullRequest) ([]string, error) {
		called = true
		return []string{"status_checks"}, nil
	}

	start(false, 0).Finish(ctx, 403, nil)
	start(false, 0).Finish(ctx, 0, nil)
	start(false, 0).Finish(ctx, 500, nil)
	assert.Equal(t, []string{"fail", "pass"}, results(t), "403 is fail, 0 is pass, 500 records nothing")

	var nilSuite *Suite
	nilSuite.Finish(ctx, 0, nil) // does nothing
	assert.Len(t, rows(t, 1), 2)

	// a merge of change request 2 (a fixture)
	start(true, 2).Finish(ctx, 0, list("status_checks"))
	start(true, 2).Finish(ctx, 0, list())
	start(true, 2).Finish(ctx, 0, func(context.Context, *issues_model.PullRequest) ([]string, error) { return nil, errors.New("boom") })
	start(true, 99999).Finish(ctx, 0, list()) // the change request cannot be loaded
	assert.Equal(t, []string{"fail", "pass", "bypass", "pass", "bypass", "bypass"}, results(t))

	// an update-branch push carries the change request ID but is no merge: pass, and unmet is not called (B2)
	start(false, 2).Finish(ctx, 0, spy)
	assert.False(t, called)
	assert.Equal(t, "pass", rows(t, 1)[6].Result)

	last := rows(t, 1)[0]
	assert.Equal(t, rulesuite_model.Suite{ID: last.ID, RepoID: 1, RuleKind: "branch", RuleID: 7, RuleName: "main", Ref: "refs/heads/main", BeforeSHA: "aaa", AfterSHA: "bbb", ActorID: 2, Result: "fail", CreatedUnix: last.CreatedUnix}, *last)
}

func TestBypassMarks(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	unmet := func(reasons ...string) func(context.Context, *issues_model.PullRequest) ([]string, error) {
		return func(context.Context, *issues_model.PullRequest) ([]string, error) { return reasons, nil }
	}

	direct := start(false, 0)
	direct.MarkBypass()
	direct.Finish(ctx, 0, nil)
	refused := start(false, 0)
	refused.MarkBypass()
	refused.Finish(ctx, 403, nil)
	assert.Equal(t, []string{"bypass", "fail"}, results(t))
	assert.False(t, direct.MergeBypassed(), "not a merge")

	forced, clean := start(true, 2), start(true, 2)
	assert.False(t, forced.MergeBypassed(), "before Finish")
	forced.Finish(ctx, 0, unmet("status_checks"))
	clean.Finish(ctx, 0, unmet())
	assert.True(t, forced.MergeBypassed())
	assert.False(t, clean.MergeBypassed())

	var none *Suite
	none.MarkBypass()
	assert.False(t, none.MergeBypassed())
}

func TestFinishStoresNoMessage(t *testing.T) {
	typ := reflect.TypeFor[rulesuite_model.Suite]()
	for i := range typ.NumField() {
		n := strings.ToLower(typ.Field(i).Name)
		for _, bad := range []string{"message", "text", "reason", "error", "output"} {
			assert.NotContains(t, n, bad, "the row holds no refusal text (RV-10)")
		}
	}
}

func TestKeepNewest(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	for i := 0; i < 105; i++ {
		require.NoError(t, rulesuite_model.Insert(ctx, &rulesuite_model.Suite{RepoID: 1, RuleKind: "branch", RuleName: "main", Ref: "refs/heads/main", Result: "pass"}))
	}
	for i := 0; i < 3; i++ {
		require.NoError(t, rulesuite_model.Insert(ctx, &rulesuite_model.Suite{RepoID: 2, RuleKind: "branch", RuleName: "main", Ref: "refs/heads/main", Result: "pass"}))
	}
	all := rows(t, 1)
	require.NoError(t, keepNewest(ctx, 1, 100))
	kept := rows(t, 1)
	require.Len(t, kept, 100)
	assert.Equal(t, all[5].ID, kept[0].ID, "the newest 100 stay")
	assert.Len(t, rows(t, 2), 3, "another repository is untouched")
	require.NoError(t, keepNewest(ctx, 1, 100)) // nothing more to prune
	assert.Len(t, rows(t, 1), 100)
}

func TestList(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	insert := func(repoID int64, name, ref, result string, actor int64, at time.Time) {
		_, err := db.GetEngine(ctx).NoAutoTime().Insert(&rulesuite_model.Suite{RepoID: repoID, RuleKind: "branch", RuleName: name, Ref: ref, Result: result, ActorID: actor, CreatedUnix: timeutil.TimeStamp(at.Unix())})
		require.NoError(t, err)
	}
	t0 := time.Now().Add(-time.Hour).Truncate(time.Second)
	insert(1, "main", "refs/heads/main", "fail", 2, t0)
	insert(1, "release/*", "refs/heads/release/1", "pass", 4, t0.Add(10*time.Second))
	insert(1, "main", "refs/heads/main", "pass", user_model.ActionsUserID, t0.Add(20*time.Second))
	insert(1, "main", "refs/heads/main", "pass", user_model.DeployKeyUserID, t0.Add(30*time.Second))
	insert(1, "main", "refs/heads/main", "pass", 0, t0.Add(40*time.Second))
	insert(1, "main", "refs/heads/main", "pass", 99999, t0.Add(50*time.Second))
	insert(2, "main", "refs/heads/main", "fail", 2, t0)

	got, total, err := List(ctx, repo1, &ListOptions{Page: 1, Limit: 50})
	require.NoError(t, err)
	assert.EqualValues(t, 6, total, "a second repository's rows never appear")
	require.Len(t, got, 6)
	for _, s := range got {
		assert.Equal(t, repo1.FullName(), s.Repository.FullName)
		require.Len(t, s.RuleEvaluations, 1)
		assert.Equal(t, s.Result, s.RuleEvaluations[0].Result)
	}
	// newest first; the actors render as the hook knows them (RV-18)
	assert.Equal(t, []string{"Ghost", "Ghost", "(deploy-key)", "gitea-actions"}, []string{got[0].Actor.Login, got[1].Actor.Login, got[2].Actor.Login, got[3].Actor.Login})
	assert.EqualValues(t, -1, got[0].Actor.ID)
	assert.EqualValues(t, -3, got[2].Actor.ID)
	assert.EqualValues(t, -2, got[3].Actor.ID)
	assert.Equal(t, "main", got[3].RuleEvaluations[0].RuleSource.Name)
	assert.Equal(t, "branch", got[3].RuleEvaluations[0].RuleSource.Type)

	filter := func(o ListOptions) []*int64 {
		o.Page, o.Limit = 1, 50
		res, _, err := List(ctx, repo1, &o)
		require.NoError(t, err)
		var ids []*int64
		for _, s := range res {
			id := s.ID
			ids = append(ids, &id)
		}
		return ids
	}
	assert.Len(t, filter(ListOptions{RuleName: "release/*"}), 1)
	assert.Len(t, filter(ListOptions{Result: "fail"}), 1)
	assert.Len(t, filter(ListOptions{Ref: "refs/heads/release/1"}), 1)
	assert.Len(t, filter(ListOptions{Actor: "gitea-actions"}), 1, "the -2 row only")
	assert.Len(t, filter(ListOptions{Actor: "(deploy-key)"}), 1)
	assert.Empty(t, filter(ListOptions{Actor: "Ghost"}), "the ghost ID holds no row")
	assert.Empty(t, filter(ListOptions{Actor: "nobody-here"}))
	u2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	assert.Len(t, filter(ListOptions{Actor: u2.Name}), 1)
	since := t0.Add(15 * time.Second)
	assert.Len(t, filter(ListOptions{Since: &since}), 4)
	assert.Len(t, filter(ListOptions{Before: &since}), 2)
	exact := t0.Add(10 * time.Second)
	assert.Len(t, filter(ListOptions{Since: &exact, Before: &since}), 1, "since is inclusive")

	p1, total, err := List(ctx, repo1, &ListOptions{Page: 1, Limit: 4})
	require.NoError(t, err)
	p2, _, err := List(ctx, repo1, &ListOptions{Page: 2, Limit: 4})
	require.NoError(t, err)
	assert.EqualValues(t, 6, total)
	assert.Len(t, p1, 4)
	assert.Len(t, p2, 2)
	assert.Greater(t, p1[3].ID, p2[0].ID)
}

func TestMatchTag(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	insert := func(pattern string, users ...int64) {
		require.NoError(t, git_model.InsertProtectedTag(ctx, &git_model.ProtectedTag{RepoID: 1, NamePattern: pattern, AllowlistUserIDs: users}))
	}
	_, err := db.GetEngine(ctx).Where("repo_id = ?", 1).Delete(new(git_model.ProtectedTag))
	require.NoError(t, err)
	insert("v*", 2)
	insert(`/^v[0-9]+$/`, 4)
	tags, err := git_model.GetProtectedTags(ctx, 1) // not compiled yet
	require.NoError(t, err)

	pt, err := MatchTag(ctx, tags, "v1", 2)
	require.NoError(t, err)
	require.NotNil(t, pt)
	assert.Equal(t, "v*", pt.NamePattern, "the glob rule matches without a panic and allows user 2")

	pt, err = MatchTag(ctx, tags, "v1", 4)
	require.NoError(t, err)
	assert.Equal(t, `/^v[0-9]+$/`, pt.NamePattern, "the first rule that allows the pusher decides")

	pt, err = MatchTag(ctx, tags, "v1", 5)
	require.NoError(t, err)
	assert.Equal(t, "v*", pt.NamePattern, "none allows: the first matching rule")

	pt, err = MatchTag(ctx, tags, "va", 2)
	require.NoError(t, err)
	assert.Equal(t, "v*", pt.NamePattern)
	pt, err = MatchTag(ctx, tags, "x1", 2)
	require.NoError(t, err)
	assert.Nil(t, pt, "no match")

	insert("/[/", 2)
	bad, err := git_model.GetProtectedTags(ctx, 1)
	require.NoError(t, err)
	_, err = MatchTag(ctx, bad, "v1", 5) // nobody allows: the loop reaches the invalid rule
	require.Error(t, err)
	assert.Nil(t, StartTag(ctx, 1, bad, git.RefName("refs/tags/v1"), "0", "abc", 5), "an invalid pattern gives no suite")
	good := StartTag(ctx, 1, tags, git.RefName("refs/tags/v1"), "0", "abc", 4)
	require.NotNil(t, good)
	good.Finish(ctx, 0, nil)
	got := rows(t, 1)
	require.Len(t, got, 1)
	assert.Equal(t, "tag", got[0].RuleKind)
	assert.Equal(t, "pass", got[0].Result)
	assert.EqualValues(t, 4, got[0].ActorID)
}
