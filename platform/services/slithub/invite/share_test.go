// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package invite

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_apps_model "gitea.dev/models/slithub/apps"
	slithub_share "gitea.dev/models/slithub/share"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	repo_service "gitea.dev/services/repository"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSetPreventSharingRemovesSharesInHierarchy(t *testing.T) {
	prepare(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	org3 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	group := privateGroup(t, 6, 2) // A-154 precondition: Rule 4 needs a receiving group as restrictive as the private repository
	s, err := Share(t.Context(), usr(t, 2), ShareObject{Repo: repo}, group, "guest", time.Time{})
	require.NoError(t, err)
	removed, err := SetPreventSharing(t.Context(), usr(t, 2), org3, true)
	require.NoError(t, err)
	assert.Equal(t, []int64{s.ID}, removed)
	rows, err := slithub_share.ListShares(t.Context(), slithub_share.KindRepo, repo.ID)
	require.NoError(t, err)
	assert.Empty(t, rows)
	assert.EqualValues(t, 1, events(t, "share_policy_update"))
}

func TestShareRefusedWhilePrevented(t *testing.T) {
	prepare(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	group := privateGroup(t, 6, 2) // A-154 precondition: Rule 4 needs a receiving group as restrictive as the private repository
	require.NoError(t, slithub_share.SetPolicy(t.Context(), 3, true, 2))
	_, err := Share(t.Context(), usr(t, 2), ShareObject{Repo: repo}, group, "guest", time.Time{})
	assert.Equal(t, http.StatusConflict, status(err))
	assert.Contains(t, err.Error(), "rule prevent_sharing")
}

func TestListReceivedMasksUnreadableRepo(t *testing.T) {
	prepare(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}) // private org3/repo3
	group := privateGroup(t, 6, 2)                                             // A-154 precondition: Rule 4 needs a receiving group as restrictive as the private repository
	_, err := Share(t.Context(), usr(t, 2), ShareObject{Repo: repo}, group, "minimal", time.Time{})
	require.NoError(t, err)
	list, err := ListReceived(t.Context(), usr(t, 28), group) // member of org 6, no access to repo3
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Empty(t, list[0].Target)
	list, err = ListReceived(t.Context(), usr(t, 1), group) // site administrator reads every repository
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "org3/repo3", list[0].Target)
}

func TestShareValidates(t *testing.T) {
	prepare(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	group := privateGroup(t, 6, 2) // A-154 precondition: Rule 4 needs a receiving group as restrictive as the private repository
	_, err := Share(t.Context(), usr(t, 2), ShareObject{Repo: repo}, group, "auditor", time.Time{})
	assert.Equal(t, http.StatusUnprocessableEntity, status(err))
	_, err = Share(t.Context(), usr(t, 8), ShareObject{Repo: repo}, group, "guest", time.Time{})
	assert.Equal(t, http.StatusForbidden, status(err))
	org3 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	_, err = Share(t.Context(), usr(t, 2), ShareObject{Group: org3}, org3, "guest", time.Time{})
	assert.Equal(t, http.StatusUnprocessableEntity, status(err), "rule hierarchy")
}

// S31 :38: a personal repository and a repository of a private organisation are shared with a group.
func TestSharePersonalAndPrivateOrgRepo(t *testing.T) {
	prepare(t)
	subgroup17(t)
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	org3 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	_, err := Share(t.Context(), usr(t, 2), ShareObject{Repo: repo1}, org3, "developer", time.Time{})
	require.NoError(t, err)
	p, err := access_model.GetIndividualUserRepoPermission(t.Context(), repo1, usr(t, 4))
	require.NoError(t, err)
	assert.True(t, p.CanWrite(unit.TypeCode), "a maintainer of the receiving group writes through a Developer share")

	repo41 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 41})
	org17 := privateGroup(t, 17) // A-154 precondition (Rule 4); user 1, the doer, is the site administrator
	_, err = Share(t.Context(), usr(t, 1), ShareObject{Repo: repo41}, org17, "guest", time.Time{})
	require.NoError(t, err)
	u15 := usr(t, 15)
	p, err = access_model.GetIndividualUserRepoPermission(t.Context(), repo41, u15)
	require.NoError(t, err)
	assert.True(t, p.CanRead(unit.TypeIssues))
	assert.False(t, p.CanWrite(unit.TypeCode))
	require.NoError(t, repo41.LoadOwner(t.Context()))
	assert.False(t, organization.HasOrgOrUserVisible(t.Context(), repo41.Owner, u15), "the private organisation stays invisible")
}

// setVisibility sets the visibility of a user or organisation.
func setVisibility(t *testing.T, id int64, v structs.VisibleType) {
	t.Helper()
	_, err := db.GetEngine(t.Context()).ID(id).Cols("visibility").Update(&user_model.User{Visibility: v})
	require.NoError(t, err)
}

// privateGroup sets organisation id private and makes the doers members, so the receiving group stays visible to
// them (contract X16b 4.5, A-154); it returns the reloaded organisation.
func privateGroup(t *testing.T, id int64, doers ...int64) *organization.Organization {
	t.Helper()
	setVisibility(t, id, structs.VisibleTypePrivate)
	for _, uid := range doers {
		ok, err := organization.IsOrganizationMember(t.Context(), id, uid)
		require.NoError(t, err)
		if !ok {
			require.NoError(t, db.Insert(t.Context(), &organization.OrgUser{OrgID: id, UID: uid}))
		}
	}
	return unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: id})
}

func shareCount(t *testing.T, kind string, target, group int64) int64 {
	t.Helper()
	n, err := db.GetEngine(t.Context()).Where("kind = ? AND target_id = ? AND group_id = ?", kind, target, group).Count(new(slithub_share.Share))
	require.NoError(t, err)
	return n
}

// BR-ORG-02-027 Rule 4 (Reading D-6): a project is not shared with a group whose visibility is less restrictive.
func TestShareRefusedForLessRestrictiveGroup(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo3 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	org6 := func() *organization.Organization {
		return unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 6})
	}
	_, err := Share(ctx, usr(t, 1), ShareObject{Repo: repo3}, org6(), "guest", time.Time{})
	assert.Equal(t, http.StatusUnprocessableEntity, status(err))
	assert.Contains(t, err.Error(), "group: rule visibility")
	assert.NotContains(t, err.Error(), org6().Name)
	assert.Zero(t, shareCount(t, slithub_share.KindRepo, repo3.ID, 6))
	setVisibility(t, 6, structs.VisibleTypeLimited)
	_, err = Share(ctx, usr(t, 1), ShareObject{Repo: repo3}, org6(), "guest", time.Time{})
	assert.Equal(t, http.StatusUnprocessableEntity, status(err))
	setVisibility(t, 6, structs.VisibleTypePrivate)
	_, err = Share(ctx, usr(t, 1), ShareObject{Repo: repo3}, org6(), "guest", time.Time{})
	require.NoError(t, err)

	setVisibility(t, 6, structs.VisibleTypePublic)
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	_, err = Share(ctx, usr(t, 2), ShareObject{Repo: repo1}, org6(), "guest", time.Time{})
	require.NoError(t, err, "a public project is shared with a public group")
	setVisibility(t, 2, structs.VisibleTypeLimited)
	repo1 = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	_, err = Share(ctx, usr(t, 2), ShareObject{Repo: repo1}, org6(), "guest", time.Time{})
	assert.Equal(t, http.StatusUnprocessableEntity, status(err), "a public repository of a limited owner is not shared with a public group")
}

// BR-ORG-02-027 Rule 3 option 2 (Reading D-8): sharing.within_hierarchy limits shares to the owning hierarchy.
func TestShareWithinHierarchyOption(t *testing.T) {
	prepare(t)
	subgroup17(t) // organisation 17 is a subgroup of organisation 3
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	repo3 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	other, sub := privateGroup(t, 6, 2), privateGroup(t, 17, 2)
	on := registry.Value{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeySharingWithinHierarchy, Value: true}

	registry.Replace([]registry.Value{on})
	_, err := Share(ctx, usr(t, 2), ShareObject{Repo: repo3}, other, "guest", time.Time{})
	assert.Equal(t, http.StatusUnprocessableEntity, status(err))
	assert.Contains(t, err.Error(), "group: rule within_hierarchy")
	assert.NotContains(t, err.Error(), other.Name)
	assert.Zero(t, shareCount(t, slithub_share.KindRepo, repo3.ID, other.ID))
	_, err = Share(ctx, usr(t, 2), ShareObject{Repo: repo3}, sub, "guest", time.Time{})
	require.NoError(t, err, "a subgroup of the same root")

	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	_, err = Share(ctx, usr(t, 2), ShareObject{Repo: repo1}, other, "guest", time.Time{})
	require.NoError(t, err, "a personal repository is not limited")

	registry.Replace([]registry.Value{on, {ScopeKind: registry.ScopeInstance, Key: registry.KeySharingWithinHierarchy, Value: false, Locked: true}})
	_, err = Share(ctx, usr(t, 2), ShareObject{Repo: repo3}, other, "guest", time.Time{})
	require.NoError(t, err, "locked off at the instance: the organisation row is ignored")

	registry.Replace(nil)
	_, err = Share(ctx, usr(t, 2), ShareObject{Repo: repo3}, other, "developer", time.Time{})
	require.NoError(t, err, "switch off")
}

// X15-30 (Reading D-9): the purge of a repository deletes its share, invitation, expiry and installation rows.
func TestDeleteRepositoryDeletesShareRows(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	for _, id := range []int64{1, 2} {
		require.NoError(t, db.Insert(ctx, &slithub_share.Share{Kind: slithub_share.KindRepo, TargetID: id, GroupID: 3, MaxRole: "guest"}))
		h := "x16b-test-hash-" + strconv.FormatInt(id, 10)
		require.NoError(t, db.Insert(ctx, &slithub_share.Invitation{Kind: slithub_share.KindRepo, RepoID: id, Email: "x16b@example.org", TokenHash: &h}))
		require.NoError(t, db.Insert(ctx, &slithub_share.AccessExpiry{Kind: slithub_share.KindRepo, TargetID: id, UserID: 4, ExpiresUnix: time.Now().Add(time.Hour).Unix()}))
		require.NoError(t, db.Insert(ctx, &slithub_apps_model.InstallationRepo{InstallationID: 900 + id, RepoID: id}))
	}
	count := func(id int64) [4]int64 {
		var c [4]int64
		var err error
		c[0], err = db.GetEngine(ctx).Where("kind = ? AND target_id = ?", slithub_share.KindRepo, id).Count(new(slithub_share.Share))
		require.NoError(t, err)
		c[1], err = db.GetEngine(ctx).Where("kind = ? AND repo_id = ?", slithub_share.KindRepo, id).Count(new(slithub_share.Invitation))
		require.NoError(t, err)
		c[2], err = db.GetEngine(ctx).Where("kind = ? AND target_id = ?", slithub_share.KindRepo, id).Count(new(slithub_share.AccessExpiry))
		require.NoError(t, err)
		c[3], err = db.GetEngine(ctx).Where("repo_id = ?", id).Count(new(slithub_apps_model.InstallationRepo))
		require.NoError(t, err)
		return c
	}
	require.Equal(t, [4]int64{1, 1, 1, 1}, count(1))
	require.NoError(t, repo_service.DeleteRepositoryDirectly(ctx, 1))
	assert.Equal(t, [4]int64{0, 0, 0, 0}, count(1), "the rows of the purged repository are gone")
	assert.Equal(t, [4]int64{1, 1, 1, 1}, count(2), "the rows of another repository stay")
}

func shareRow(t *testing.T, repoID, groupID, expires int64) *slithub_share.Share {
	s := &slithub_share.Share{Kind: slithub_share.KindRepo, TargetID: repoID, GroupID: groupID, MaxRole: "guest", ExpiresUnix: expires, CreatedBy: 2, CreatedUnix: time.Now().Unix()}
	require.NoError(t, slithub_share.SaveShare(t.Context(), s))
	return s
}

func allShares(t *testing.T) int64 {
	n, err := db.GetEngine(t.Context()).Count(new(slithub_share.Share))
	require.NoError(t, err)
	return n
}

// BR-ORG-02-027 Rule 4 after a visibility change (contract X17 4.6, Q5 default): a change that would make a shared
// project more restrictive than its receiving group is refused 422 naming the share; the share stays.
func TestVisibilityChangeBreakingShareRefused(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	setVisibility(t, 3, structs.VisibleTypePublic)                           // org A
	setVisibility(t, 6, structs.VisibleTypePublic)                           // org B
	q := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 32}) // public org3/repo21
	require.False(t, q.IsPrivate)
	orgA := func() *user_model.User { return usr(t, 3) }

	// no share: every change passes
	require.NoError(t, CheckRepoVisibilityChange(ctx, usr(t, 2), q, true))
	require.NoError(t, CheckGroupVisibilityChange(ctx, usr(t, 2), orgA(), structs.VisibleTypePrivate))

	// an expired share grants nothing and blocks nothing
	expired := shareRow(t, q.ID, 6, time.Now().Unix()-60)
	require.NoError(t, CheckRepoVisibilityChange(ctx, usr(t, 2), q, true))
	require.NoError(t, CheckGroupVisibilityChange(ctx, usr(t, 2), orgA(), structs.VisibleTypeLimited))
	require.NoError(t, slithub_share.DeleteShareByID(ctx, expired.ID))

	shareRow(t, q.ID, 6, 0)
	before := allShares(t)
	err := CheckRepoVisibilityChange(ctx, usr(t, 2), q, true)
	require.Equal(t, http.StatusUnprocessableEntity, status(err), "(a) the project made private")
	assert.Contains(t, err.Error(), "rule share_visibility")
	assert.Contains(t, err.Error(), q.FullName())
	assert.Contains(t, err.Error(), "org6")
	assert.NoError(t, CheckRepoVisibilityChange(ctx, usr(t, 2), q, false), "no change")
	for _, v := range []structs.VisibleType{structs.VisibleTypePrivate, structs.VisibleTypeLimited} {
		err = CheckGroupVisibilityChange(ctx, usr(t, 2), orgA(), v)
		assert.Equal(t, http.StatusUnprocessableEntity, status(err), "(b) the owner made %s", v)
	}

	// (c) a private project of A shared with private org C; C made public
	p := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}) // private org3/repo3
	setVisibility(t, 7, structs.VisibleTypePrivate)
	require.NoError(t, CheckGroupVisibilityChange(ctx, usr(t, 1), usr(t, 7), structs.VisibleTypePublic), "no share yet")
	shareRow(t, p.ID, 7, 0)
	before++
	err = CheckGroupVisibilityChange(ctx, usr(t, 1), usr(t, 7), structs.VisibleTypePublic)
	require.Equal(t, http.StatusUnprocessableEntity, status(err), "(c) the group made public")
	assert.Contains(t, err.Error(), p.FullName())
	assert.NoError(t, CheckGroupVisibilityChange(ctx, usr(t, 1), usr(t, 7), structs.VisibleTypePrivate), "no change")
	assert.Equal(t, before, allShares(t), "the shares stay")
}

// BR-ORG-02-027 Rule 4 at a transfer of a shared project (contract X17 4.6 (d)).
func TestTransferIntoPrivateOrgBreakingShareRefused(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	setVisibility(t, 6, structs.VisibleTypePublic)
	setVisibility(t, 7, structs.VisibleTypePrivate)
	setVisibility(t, 17, structs.VisibleTypePublic)
	q := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 32})
	require.NoError(t, CheckTransfer(ctx, usr(t, 2), q, usr(t, 7)), "no share")
	shareRow(t, q.ID, 6, 0)
	err := CheckTransfer(ctx, usr(t, 2), q, usr(t, 7))
	require.Equal(t, http.StatusUnprocessableEntity, status(err), "to a private organisation")
	assert.Contains(t, err.Error(), "rule share_visibility")
	assert.NoError(t, CheckTransfer(ctx, usr(t, 2), q, usr(t, 17)), "to a public organisation")

	// accept of a pending transfer of the shared public user2/repo1 into org 3 made limited
	r1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	assert.NoError(t, CheckTransfer(ctx, usr(t, 2), r1, nil), "no pending transfer")
	shareRow(t, r1.ID, 6, 0)
	setVisibility(t, 3, structs.VisibleTypeLimited)
	require.NoError(t, repo_model.CreatePendingRepositoryTransfer(ctx, usr(t, 2), usr(t, 3), r1.ID, nil, false))
	err = CheckTransfer(ctx, usr(t, 2), r1, nil)
	assert.Equal(t, http.StatusUnprocessableEntity, status(err), "accept into a limited organisation")
	assert.NoError(t, CheckTransfer(ctx, usr(t, 5), r1, nil), "a doer who may not accept is not checked")
}
