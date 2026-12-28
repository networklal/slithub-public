// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package branches_test

import (
	"testing"
	"time"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/services/slithub/branches"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func TestParseView(t *testing.T) {
	assert.Equal(t, branches.ViewAll, branches.ParseView(""))
	assert.Equal(t, branches.ViewAll, branches.ParseView("nonsense"))
	assert.Equal(t, branches.ViewYours, branches.ParseView("yours"))
	assert.Equal(t, branches.ViewActive, branches.ParseView("active"))
	assert.Equal(t, branches.ViewStale, branches.ParseView("stale"))
}

func TestFilter(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace(nil)
	ctx := t.Context()
	const repoID = 987655
	now := time.Now()
	ago := func(days int) timeutil.TimeStamp { return timeutil.TimeStamp(now.AddDate(0, 0, -days).Unix()) }
	add := func(name string, days int, pusher int64, deleted bool) {
		require.NoError(t, db.Insert(ctx, &git_model.Branch{RepoID: repoID, Name: name, CommitID: "0123456789012345678901234567890123456789", PusherID: pusher, CommitTime: ago(days), IsDeleted: deleted}))
	}
	add("fresh", 1, 1, false)
	add("d80", 80, 2, false)
	add("d100", 100, 1, false)
	add("d200", 200, 2, false)
	add("gone", 150, 1, true)

	find := func(view branches.View, doer *user_model.User) []string {
		opts := git_model.FindBranchOptions{RepoID: repoID, IsDeletedBranch: optional.None[bool]()}
		branches.Filter(view, doer, now)(&opts)
		list, err := db.Find[git_model.Branch](ctx, opts)
		require.NoError(t, err)
		var names []string
		for _, b := range list {
			names = append(names, b.Name)
		}
		return names
	}
	u1 := &user_model.User{ID: 1}

	assert.ElementsMatch(t, []string{"fresh", "d80", "d100", "d200", "gone"}, find(branches.ViewAll, u1))
	assert.ElementsMatch(t, []string{"fresh", "d80"}, find(branches.ViewActive, u1))
	assert.Equal(t, []string{"d200", "d100"}, find(branches.ViewStale, u1), "oldest first, deleted branches left out")
	assert.ElementsMatch(t, []string{"fresh", "d100"}, find(branches.ViewYours, u1))
	assert.Empty(t, find(branches.ViewYours, nil), "an anonymous viewer has no Yours view")

	// two months: the 80 day branch moves from active to stale
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyBranchesStaleMonths, Value: int64(2)}})
	assert.ElementsMatch(t, []string{"fresh"}, find(branches.ViewActive, u1))
	assert.Equal(t, []string{"d200", "d100", "d80"}, find(branches.ViewStale, u1))
}
