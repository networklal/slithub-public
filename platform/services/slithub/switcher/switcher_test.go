// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package switcher

import (
	"strings"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func names(es []Entry) []string {
	out := make([]string, 0, len(es))
	for _, e := range es {
		out = append(out, e.FullName)
	}
	return out
}

func TestParseIDs(t *testing.T) {
	assert.Equal(t, []int64{1, 2, 3}, ParseIDs("1, 2,x,3,-4,0"))
	assert.Len(t, ParseIDs("1,2,3,4,5,6,7,8,9,10,11,12"), 10)
	assert.Empty(t, ParseIDs(""))
}

func TestSwitcher(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})

	// repository 2 is private and not reachable by user4, repository 1 is public: the private ID is dropped, order kept
	res, err := Query(t.Context(), doer, "", []int64{2, 1, 999999}, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"user2/repo1"}, names(res.Frequent))
	assert.Empty(t, res.Search)

	// 11 IDs are read as 10
	assert.Len(t, ParseIDs("1,2,3,4,5,6,7,8,9,10,11"), 10)

	// a query of 101 characters is refused with the rule message
	_, err = Query(t.Context(), doer, strings.Repeat("a", 101), nil, nil)
	require.ErrorIs(t, err, ErrQueryLength)
	assert.Contains(t, err.Error(), "switcher: rule query_length: the query is longer than 100 characters")
	_, err = Query(t.Context(), doer, strings.Repeat("a", 100), nil, nil)
	require.NoError(t, err)

	// ":name" limits to projects, "name" adds the search link
	res, err = Query(t.Context(), doer, ":repo1", nil, nil)
	require.NoError(t, err)
	assert.Empty(t, res.Search)
	res, err = Query(t.Context(), doer, "repo1", nil, nil)
	require.NoError(t, err)
	assert.Equal(t, "/explore/repos?q=repo1", res.Search)

	// starred: a star on a repository the user cannot read is not listed, a star on a public one is
	require.NoError(t, db.Insert(t.Context(), &repo_model.Star{UID: 4, RepoID: 2}))
	require.NoError(t, db.Insert(t.Context(), &repo_model.Star{UID: 4, RepoID: 1}))
	res, err = Query(t.Context(), doer, "", nil, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"user2/repo1"}, names(res.Starred))

	// the filter hook drops a repository from every section
	res, err = Query(t.Context(), doer, "", []int64{1}, func(r *repo_model.Repository) bool { return r.ID != 1 })
	require.NoError(t, err)
	assert.Empty(t, res.Frequent)
	assert.Empty(t, res.Starred)
}

func TestSwitcherQuery(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	q := func(text string) *Result {
		res, err := Query(t.Context(), doer, text, nil, nil)
		require.NoError(t, err)
		return res
	}

	// a private collaboration repository (repo3 of org3) and a private team repository (repo5 of org3)
	yours := names(q("org3/repo").Yours)
	assert.Contains(t, yours, "org3/repo3")
	assert.Contains(t, yours, "org3/repo5")

	// owner/name matching: the owner must end with the first part, the name start with the second
	assert.Equal(t, []string{"org3/repo3"}, names(q("ORG3/REPO3").Yours))
	assert.Empty(t, q("rg3/repo3x").Yours)
	assert.Empty(t, q("a/b/c").Yours)

	// LIKE wildcards are literal: "repo_" must not match "repo1"
	assert.Empty(t, q("re_o1").Yours)
	assert.Empty(t, q("re%1").Yours)
	assert.NotEmpty(t, q("repo1").Yours)

	// a topic-only match does not list the repository
	require.NoError(t, repo_model.SaveTopics(t.Context(), 1, "zzqtopic"))
	assert.Empty(t, q("zzqtopic").Yours)

	// a pending repository is absent, also from frequent, where it gives the same answer as an unknown ID (L5)
	res, err := Query(t.Context(), doer, "", []int64{3, 5, 999999}, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"org3/repo3", "org3/repo5"}, names(res.Frequent))
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 3, DeletedBy: 2}))
	assert.NotContains(t, names(q("org3/repo").Yours), "org3/repo3")
	assert.Contains(t, names(q("org3/repo").Yours), "org3/repo5")
	res, err = Query(t.Context(), doer, "", []int64{3, 5, 999999}, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"org3/repo5"}, names(res.Frequent))

	// a matching star older than the ten most recently updated stars is present
	var ids []int64
	require.NoError(t, db.GetEngine(t.Context()).Table("repository").Cols("id").Where("is_private = ? AND id <> 17", false).Find(&ids))
	ids = append(ids, 17)
	for _, id := range ids {
		if exist, _ := db.GetEngine(t.Context()).Where("uid = 2 AND repo_id = ?", id).Exist(new(repo_model.Star)); !exist {
			require.NoError(t, db.Insert(t.Context(), &repo_model.Star{UID: 2, RepoID: id}))
		}
	}
	_, err = db.GetEngine(t.Context()).Exec("UPDATE repository SET updated_unix = 5000 WHERE id <> 17")
	require.NoError(t, err)
	_, err = db.GetEngine(t.Context()).Exec("UPDATE repository SET updated_unix = 1000 WHERE id = 17")
	require.NoError(t, err)
	require.Greater(t, len(ids), 11)
	assert.NotContains(t, names(q("").Starred), "user15/big_test_public_1")
	assert.Equal(t, []string{"user15/big_test_public_1"}, names(q("user15/big_test_public_1").Starred))
}

// TestSwitcherEqualUpdateTimes: projects updated in the same second are cut to the section size by ID, not by the
// place of their rows in the table, which PostgreSQL changes with every update and vacuum.
func TestSwitcherEqualUpdateTimes(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	_, err := db.GetEngine(t.Context()).Exec("UPDATE repository SET updated_unix = 5000 WHERE owner_id = 2")
	require.NoError(t, err)
	var ids []int64
	require.NoError(t, db.GetEngine(t.Context()).Table("repository").Cols("id").Where("owner_id = 2").OrderBy("id").Find(&ids))
	require.Greater(t, len(ids), yoursCap)
	for _, id := range ids {
		if exist, _ := db.GetEngine(t.Context()).Where("uid = 2 AND repo_id = ?", id).Exist(new(repo_model.Star)); !exist {
			require.NoError(t, db.Insert(t.Context(), &repo_model.Star{UID: 2, RepoID: id}))
		}
	}
	// rewrite the rows from the last to the first, so that repository 1 is the last row of the table
	for i := len(ids) - 1; i >= 0; i-- {
		_, err = db.GetEngine(t.Context()).Exec("UPDATE repository SET num_stars = num_stars WHERE id = ?", ids[i])
		require.NoError(t, err)
	}
	res, err := Query(t.Context(), doer, "user2/", nil, nil) // exactly the projects user2 owns
	require.NoError(t, err)
	for name, section := range map[string][]Entry{"starred": res.Starred, "yours": res.Yours} {
		got := make([]int64, 0, len(section))
		for _, e := range section {
			got = append(got, e.ID)
		}
		assert.Equal(t, ids[:sectionCap], got, name)
	}
}

// TestSwitcherUnitScopedTeam: a team that reaches no enabled unit of a private repository gives no access, so the SQL
// condition of starred and yours must not name it (H2).
func TestSwitcherUnitScopedTeam(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	const orgID = int64(3)
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5}) // no grant in org3

	// wikionly has no wiki unit; the control repository has a code unit
	repoOf := func(name string, unitType unit.Type) *repo_model.Repository {
		r := &repo_model.Repository{OwnerID: orgID, OwnerName: "org3", LowerName: name, Name: name, IsPrivate: true}
		require.NoError(t, db.Insert(ctx, r))
		if unitType != 0 {
			require.NoError(t, db.Insert(ctx, &repo_model.RepoUnit{RepoID: r.ID, Type: unitType}))
		}
		return r
	}
	teamOf := func(name string, unitType unit.Type, r *repo_model.Repository) {
		team := &organization.Team{OrgID: orgID, LowerName: name, Name: name, AccessMode: perm.AccessModeNone}
		require.NoError(t, db.Insert(ctx, team))
		require.NoError(t, db.Insert(ctx, &organization.TeamUnit{OrgID: orgID, TeamID: team.ID, Type: unitType, AccessMode: perm.AccessModeRead}))
		require.NoError(t, db.Insert(ctx, &organization.TeamRepo{OrgID: orgID, TeamID: team.ID, RepoID: r.ID}))
		require.NoError(t, db.Insert(ctx, &organization.TeamUser{OrgID: orgID, TeamID: team.ID, UID: doer.ID}))
		require.NoError(t, db.Insert(ctx, &repo_model.Star{UID: doer.ID, RepoID: r.ID}))
	}
	wikiOnly := repoOf("zzwikionly", 0)
	teamOf("zzwikiteam", unit.TypeWiki, wikiOnly)
	control := repoOf("zzcontrol", unit.TypeCode)
	teamOf("zzcodeteam", unit.TypeCode, control)

	for _, r := range []*repo_model.Repository{wikiOnly, control} {
		require.NoError(t, r.LoadOwner(ctx))
	}
	perm1, err := access_model.GetIndividualUserRepoPermission(ctx, wikiOnly, doer)
	require.NoError(t, err)
	require.False(t, perm1.HasAnyUnitAccessOrPublicAccess(), "the resolver gives the wiki-only team no access")
	perm2, err := access_model.GetIndividualUserRepoPermission(ctx, control, doer)
	require.NoError(t, err)
	require.True(t, perm2.HasAnyUnitAccessOrPublicAccess())

	for _, c := range []struct {
		q   string
		ids []int64
	}{{"", []int64{wikiOnly.ID, control.ID}}, {"zz", nil}} {
		res, err := Query(ctx, doer, c.q, c.ids, nil)
		require.NoError(t, err)
		for name, section := range map[string][]Entry{"frequent": res.Frequent, "starred": res.Starred, "yours": res.Yours} {
			assert.NotContains(t, names(section), "org3/zzwikionly", "%s of %q", name, c.q)
		}
		assert.Contains(t, names(res.Starred), "org3/zzcontrol", "starred of %q", c.q)
		assert.Contains(t, names(res.Yours), "org3/zzcontrol", "yours of %q", c.q)
	}
}

func TestSwitcherNilViewer(t *testing.T) {
	_, err := Query(t.Context(), nil, "", nil, nil)
	require.Error(t, err)
}
