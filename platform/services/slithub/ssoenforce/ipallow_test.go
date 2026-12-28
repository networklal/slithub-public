// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"
	"net/http"
	"testing"

	activities_model "gitea.dev/models/activities"
	asymkey_model "gitea.dev/models/asymkey"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/structs"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// allowList puts cidr into the list of ownerID (no SSO unit is involved) and removes it after the test.
func allowList(t *testing.T, ownerID int64, cidr string) {
	require.NoError(t, slithub_ipallow_model.Insert(t.Context(), &slithub_ipallow_model.Entry{OwnerID: ownerID, CIDR: cidr, CreatedBy: 1}))
	slithub_ipallow.ResetCache()
	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Where("owner_id = ?", ownerID).Delete(new(slithub_ipallow_model.Entry))
		slithub_ipallow.ResetCache()
	})
}

// TestListFiltersApplyAllowListWithoutSSO (contract S47 Reading (c), P26 M1): with no SSO unit and one list, the
// five filters hide what the address gate refuses.
func TestListFiltersApplyAllowListWithoutSSO(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	slithub_ssoenforce_model.ResetCache()
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}) // owner user 2
	repo3 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}) // owner org 3
	out := slithub_ipallow.WithAddr(t.Context(), "198.51.100.7")
	in := slithub_ipallow.WithAddr(t.Context(), "192.0.2.7")
	require.False(t, slithub_ssoenforce_model.AnyEnforced(out))

	repos := func() []*repo_model.Repository { return []*repo_model.Repository{repo1, repo3} }
	issues := func() issues_model.IssueList {
		return issues_model.IssueList{unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 1})} // repo 1
	}
	notes := func() activities_model.NotificationList {
		return activities_model.NotificationList{{ID: 1, Repository: repo1}, {ID: 2, Repository: repo3}}
	}
	unread, err := db.Count[activities_model.Notification](out, activities_model.FindNotificationOptions{UserID: user2.ID, Status: []activities_model.NotificationStatus{activities_model.NotificationStatusUnread}})
	require.NoError(t, err)
	require.Positive(t, unread)

	assert.False(t, Gated(out), "nothing gated without a list")
	assert.Len(t, FilterRepos(out, nil, user2, repos()), 2)
	assert.Len(t, FilterIssues(out, nil, user2, issues()), 1)
	assert.Len(t, FilterNotifications(out, nil, user2, notes()), 2)
	assert.Len(t, FilterNotificationsWeb(out, nil, nil, user2, notes()), 2)
	assert.Equal(t, unread, VisibleNotificationCount(out, nil, nil, user2, unread, activities_model.NotificationStatusUnread))

	// The sixth filter, VisibleNotifications (X17-04, contract S47 4.2), limits the query of the REST and web
	// notification lists. Organisation 3 has the only list; the repositories 1 and 2 of user 2 stand for the rest.
	t.Run("VisibleNotifications", func(t *testing.T) {
		insertUnread(t, t.Context(), user2.ID, repo3.ID)
		t.Cleanup(func() {
			_, _ = db.GetEngine(context.Background()).Where("user_id = ? AND repo_id = ?", user2.ID, repo3.ID).Delete(new(activities_model.Notification))
		})
		check := func(ctx context.Context, wantRepos []int64, msg string) {
			t.Helper()
			opts := VisibleNotifications(ctx, nil, nil, user2, unreadOf(user2.ID, 1))
			nls, err := db.Find[activities_model.Notification](ctx, opts)
			require.NoError(t, err)
			repoIDs := make([]int64, 0, len(nls))
			for _, n := range nls {
				repoIDs = append(repoIDs, n.RepoID)
			}
			assert.ElementsMatch(t, wantRepos, repoIDs, "db.Find: %s", msg)
			total, err := db.Count[activities_model.Notification](ctx, opts)
			require.NoError(t, err)
			assert.EqualValues(t, len(wantRepos), total, "db.Count: %s", msg)
		}
		check(out, []int64{1, 2, 3}, "no list: nothing is hidden")

		allowList(t, org3, "192.0.2.0/24")
		require.False(t, slithub_ssoenforce_model.AnyEnforced(out), "no SSO unit")
		check(out, []int64{1, 2}, "BR-ORG-04-018 an address outside the list hides organisation 3 only")
		check(in, []int64{1, 2, 3}, "an address inside the list keeps every row")
	})

	allowList(t, user2.ID, "192.0.2.0/24")
	assert.True(t, Gated(out))
	got := FilterRepos(out, nil, user2, repos())
	require.Len(t, got, 1, "BR-ORG-04-018 #12 the repository of the listed owner is left out")
	assert.EqualValues(t, 3, got[0].ID)
	assert.Empty(t, FilterIssues(out, nil, user2, issues()))
	assert.Len(t, FilterNotifications(out, nil, user2, notes()), 1)
	assert.Len(t, FilterNotificationsWeb(out, nil, nil, user2, notes()), 1)
	assert.Less(t, VisibleNotificationCount(out, nil, nil, user2, unread, activities_model.NotificationStatusUnread), unread)

	assert.Len(t, FilterRepos(in, nil, user2, repos()), 2, "an address inside the list keeps them")
	assert.Len(t, FilterNotifications(in, nil, user2, notes()), 2)
	assert.Equal(t, unread, VisibleNotificationCount(in, nil, nil, user2, unread, activities_model.NotificationStatusUnread))
}

// TestRefuseServAddressBeforeDeployKey (Reading (b)): the address is checked before the deploy-key exemption.
func TestRefuseServAddressBeforeDeployKey(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	slithub_ssoenforce_model.ResetCache()
	member := pick(t, ctx, org3, true)
	deploy := &asymkey_model.PublicKey{ID: 50, Type: asymkey_model.KeyTypeDeploy}
	user := &asymkey_model.PublicKey{ID: 51, OwnerID: member.ID, Type: asymkey_model.KeyTypeUser}
	assert.False(t, RefuseServ(&privCtx{Context: ctx}, deploy, nil, "org3", "198.51.100.7"), "no list: served")

	allowList(t, org3, "192.0.2.0/24")
	p := &privCtx{Context: ctx}
	assert.True(t, RefuseServ(p, deploy, nil, "org3", "198.51.100.7"), "a deploy key from outside")
	assert.Equal(t, http.StatusForbidden, p.status)
	assert.True(t, RefuseServ(&privCtx{Context: ctx}, user, member, "org3", "198.51.100.7"), "a user key from outside")
	assert.True(t, RefuseServ(&privCtx{Context: ctx}, deploy, nil, "org3", ""), "no address")
	assert.False(t, RefuseServ(&privCtx{Context: ctx}, deploy, nil, "org3", "192.0.2.7"), "a deploy key from inside")
	assert.False(t, RefuseServ(&privCtx{Context: ctx}, user, member, "org3", "192.0.2.7"), "a user key from inside")
	assert.False(t, RefuseServ(&privCtx{Context: ctx}, user, member, "user2", "198.51.100.7"), "another owner without a list")
	r := Refuse(slithub_ipallow.WithAddr(ctx, "198.51.100.7"), Request{OwnerID: org3, Data: map[string]any{"LoginMethod": actionTokenMethod}, Doer: user_model.NewActionsUser()})
	require.NotNil(t, r, "a job token from outside is refused")
	assert.True(t, r.IP)
	assert.Contains(t, r.Message, "ip: rule ip_allow_list")
	assert.NotContains(t, r.Message, "192.0.2", "no range is named")
}

// TestAddressRefusalConcealsPrivateOrg (contract S47 Reading (p)): an address refusal names a private organisation
// only to a caller who may know it; the request is refused in every case.
func TestAddressRefusalConcealsPrivateOrg(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	slithub_ssoenforce_model.ResetCache()
	const privateOrg, publicOrg, missingOwner = int64(23), int64(3), int64(999999)
	// organisation 23 stands below organisation 3 for the ancestor member
	grouptree.Replace([]grouptree.Node{{OrgID: privateOrg, ParentID: publicOrg, Segment: "privated_org", Depth: 2}}, map[int64]string{publicOrg: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	for _, id := range []int64{privateOrg, publicOrg, missingOwner} {
		allowList(t, id, "192.0.2.0/24")
	}
	load := func(id int64) *user_model.User { return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}) }
	out := slithub_ipallow.WithAddr(t.Context(), "198.51.100.7")
	in := slithub_ipallow.WithAddr(t.Context(), "192.0.2.7")
	refuse := func(owner int64, doer *user_model.User, repo *repo_model.Repository) *Refusal {
		return Refuse(out, Request{OwnerID: owner, Doer: doer, Conceal: true, Repo: repo})
	}
	hidden := func(r *Refusal, msg string) {
		require.NotNil(t, r, msg)
		assert.True(t, r.Hidden, msg)
		assert.Equal(t, http.StatusNotFound, r.Code, msg)
		assert.Equal(t, http.StatusText(http.StatusNotFound), r.Message, msg)
	}
	named := func(r *Refusal, msg string) {
		require.NotNil(t, r, msg)
		assert.False(t, r.Hidden, msg)
		assert.Equal(t, http.StatusForbidden, r.Code, msg)
		assert.Contains(t, r.Message, "allow list of", msg)
	}
	repo41 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 41}) // private, of organisation 23

	hidden(refuse(privateOrg, load(8), nil), "a non-member")
	hidden(refuse(privateOrg, nil, nil), "anonymous")
	hidden(refuse(privateOrg, load(29), nil), "a restricted user")
	hidden(refuse(privateOrg, load(8), repo41), "no access to the repository")
	hidden(refuse(missingOwner, load(8), nil), "a failed owner lookup")
	named(refuse(privateOrg, load(5), nil), "a member")
	named(refuse(privateOrg, load(2), nil), "a member of the ancestor")
	named(refuse(privateOrg, load(1), nil), "a site administrator")
	named(refuse(publicOrg, load(8), nil), "a public organisation")

	require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 8, true))
	named(refuse(privateOrg, load(8), nil), "an auditor")
	hidden(Refuse(slithub_userclass_model.WithoutAuditorRead(out), Request{OwnerID: privateOrg, Doer: load(8), Conceal: true}), "an auditor without the auditor read")
	require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 8, false))

	require.NoError(t, db.Insert(t.Context(), &repo_model.Collaboration{RepoID: repo41.ID, UserID: 8, Mode: perm.AccessModeRead}))
	require.NoError(t, db.Insert(t.Context(), &access_model.Access{RepoID: repo41.ID, UserID: 8, Mode: perm.AccessModeRead}))
	named(refuse(privateOrg, load(8), repo41), "a doer with access to the repository")

	for _, doer := range []*user_model.User{nil, load(8), load(5), load(1)} {
		assert.Nil(t, Refuse(in, Request{OwnerID: privateOrg, Doer: doer, Conceal: true}), "inside the list")
	}

	// amendment r7: a credential that may not disclose a non-public owner gets the concealed answer
	withScope := func(owner int64, doer *user_model.User, scope any) *Refusal {
		return Refuse(out, Request{OwnerID: owner, Doer: doer, Conceal: true, Data: map[string]any{"ApiTokenScope": scope}})
	}
	const publicOnly = auth_model.AccessTokenScope("public-only,read:organization")
	const unrestricted = auth_model.AccessTokenScopeReadOrganization
	concealed := func(r *Refusal, msg string) {
		hidden(r, msg)
		if r != nil {
			assert.NotContains(t, r.Message, "privated_org", msg)
		}
	}
	require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 8, true))
	for name, uid := range map[string]int64{"an auditor": 8, "a member": 5} {
		concealed(withScope(privateOrg, load(uid), publicOnly), name+" with a public-only scope")
		named(withScope(privateOrg, load(uid), unrestricted), name+" with an unrestricted scope")
		concealed(withScope(privateOrg, load(uid), string(unrestricted)), name+" with an untyped scope value")
		concealed(withScope(privateOrg, load(uid), auth_model.AccessTokenScope("no-such-scope")), name+" with an unreadable scope")
	}
	require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 8, false))
	named(withScope(publicOrg, load(8), publicOnly), "a public-only scope on a public organisation")

	_, err := db.GetEngine(t.Context()).ID(privateOrg).Cols("visibility").Update(&user_model.User{Visibility: structs.VisibleTypeLimited})
	require.NoError(t, err)
	concealed(withScope(privateOrg, load(5), publicOnly), "a public-only scope on a limited organisation")
	named(withScope(privateOrg, load(5), unrestricted), "an unrestricted scope on a limited organisation")
}
