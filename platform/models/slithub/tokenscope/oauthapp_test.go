// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package tokenscope

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_oauthapproval_model "gitea.dev/models/slithub/oauthapproval"
	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/web/middleware"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtures: org3 (public) with member user2, private repo3 (ID 3), public repo21 (ID 32); app 1 of user1, app 2 of user2.
func appGrant(t *testing.T, userID, appID int64) int64 {
	g := &auth.OAuth2Grant{UserID: userID, ApplicationID: appID, Counter: 1}
	_, err := db.GetEngine(t.Context()).Where("user_id = ? AND application_id = ?", userID, appID).Delete(new(auth.OAuth2Grant))
	require.NoError(t, err)
	require.NoError(t, db.Insert(t.Context(), g))
	return g.ID
}

func prepareApps(t *testing.T) {
	prepare(t)
	for _, bean := range []any{new(slithub_oauthapproval_model.Approval), new(slithub_oauthapproval_model.Request)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil); CanSeeRepo = nil })
}

func restrict(ids ...int64) {
	var vals []registry.Value
	for _, id := range ids {
		vals = append(vals, val(registry.ScopeOrg, id, registry.KeyOAuthAppsRestricted, true))
	}
	registry.Replace(vals)
}

func appReq(t *testing.T, owner *user_model.User, repoID int64, private, read bool, grant int64) Request {
	return Request{Doer: user(t, 2), Owner: owner, RepoID: repoID, RepoPrivate: private, Read: read, GrantID: grant}
}

func TestCheckRefusesRestrictedOAuthApp(t *testing.T) {
	prepareApps(t)
	grant := appGrant(t, 2, 1)
	org := user(t, 3)
	assert.NoError(t, Check(t.Context(), appReq(t, org, 3, true, true, grant)), "no restriction")
	restrict(3)
	err := Check(t.Context(), appReq(t, org, 3, true, true, grant))
	require.ErrorIs(t, err, ErrAppRestricted)
	assert.Contains(t, err.Error(), "/org/org3/oauth_access/request")
	assert.ErrorIs(t, Check(t.Context(), appReq(t, org, 32, false, false, grant)), ErrAppRestricted, "a write to a public repository")
	assert.NoError(t, Check(t.Context(), appReq(t, org, 3, true, true, 0)), "not an OAuth2 grant")
}

func TestCheckAdmitsApprovedOAuthApp(t *testing.T) {
	prepareApps(t)
	grant := appGrant(t, 2, 1)
	restrict(3)
	require.NoError(t, slithub_oauthapproval_model.SetState(t.Context(), 3, 1, slithub_oauthapproval_model.StateApproved, 2))
	assert.NoError(t, Check(t.Context(), appReq(t, user(t, 3), 3, true, true, grant)))
	require.NoError(t, slithub_oauthapproval_model.SetState(t.Context(), 3, 1, slithub_oauthapproval_model.StateDenied, 2))
	assert.ErrorIs(t, Check(t.Context(), appReq(t, user(t, 3), 3, true, true, grant)), ErrAppRestricted)
}

func TestCheckPublicReadNotRestricted(t *testing.T) {
	prepareApps(t)
	grant := appGrant(t, 2, 1)
	restrict(3)
	assert.NoError(t, Check(t.Context(), appReq(t, user(t, 3), 32, false, true, grant)))
}

func TestAppRefusalPublicPackageRead(t *testing.T) {
	prepareApps(t)
	grant := appGrant(t, 2, 1)
	data := map[string]any{middleware.ContextDataKeyAuthCredential: "oauth2-grant:" + strconv.FormatInt(grant, 10)}
	restrict(3)
	org := user(t, 3)
	assert.NoError(t, AppRefusal(t.Context(), data, user(t, 2), org, 0, true))
	assert.ErrorIs(t, AppRefusal(t.Context(), data, user(t, 2), org, 0, false), ErrAppRestricted)
	priv := user(t, 3)
	priv.Visibility = structs.VisibleTypePrivate // the caller passes public false
	assert.ErrorIs(t, AppRefusal(t.Context(), data, user(t, 2), priv, 0, false), ErrAppRestricted)
	assert.NoError(t, AppRefusal(t.Context(), map[string]any{}, user(t, 2), org, 0, false), "no grant")
}

func TestCheckUserOwnerNotRestricted(t *testing.T) {
	prepareApps(t)
	grant := appGrant(t, 2, 1)
	restrict(2) // a stored value on a user scope ID is never read: the rule binds organisations only
	assert.NoError(t, Check(t.Context(), appReq(t, user(t, 2), 2, true, true, grant)))
}

func TestRestrictionCascadesToSubgroups(t *testing.T) {
	prepareApps(t)
	// org6 (ID 6) becomes a subgroup of org3 (ID 3)
	grouptree.Replace([]grouptree.Node{{OrgID: 6, ParentID: 3}}, map[int64]string{3: "org3"}, nil)
	sub := user(t, 6)
	grant := appGrant(t, 2, 1)
	restrict(3)
	assert.ErrorIs(t, Check(t.Context(), appReq(t, sub, 0, true, false, grant)), ErrAppRestricted, "the top binds the subgroup")
	registry.Replace([]registry.Value{val(registry.ScopeOrg, 3, registry.KeyOAuthAppsRestricted, true), val(registry.ScopeOrg, 6, registry.KeyOAuthAppsRestricted, false)})
	assert.ErrorIs(t, Check(t.Context(), appReq(t, sub, 0, true, false, grant)), ErrAppRestricted, "a subgroup off changes nothing")
	assert.EqualValues(t, 3, RestrictingAncestor(6))
	require.NoError(t, slithub_oauthapproval_model.SetState(t.Context(), 3, 1, slithub_oauthapproval_model.StateApproved, 2))
	assert.NoError(t, Check(t.Context(), appReq(t, sub, 0, true, false, grant)), "approved by the restricting level")
	restrict(3, 6)
	err := Check(t.Context(), appReq(t, sub, 0, true, false, grant))
	require.ErrorIs(t, err, ErrAppRestricted, "the subgroup tightens")
	assert.Contains(t, err.Error(), "organisation org6")
	// an application owned by a group on the path passes
	app := &auth.OAuth2Application{UID: 3, Name: "org-app", ClientID: "s42-org-app"}
	require.NoError(t, db.Insert(t.Context(), app))
	own := appGrant(t, 2, app.ID)
	assert.NoError(t, Check(t.Context(), appReq(t, sub, 0, true, false, own)))
}

// BR-IAM-05-015: an application owned by a subgroup does not pass the restriction of an ancestor (contract X17 4.8, P12).
func TestSubgroupOwnedAppDoesNotPassAncestorRestriction(t *testing.T) {
	prepareApps(t)
	grouptree.Replace([]grouptree.Node{{OrgID: 6, ParentID: 3}}, map[int64]string{3: "org3"}, nil)
	sub := user(t, 6)
	app := &auth.OAuth2Application{UID: 6, Name: "sub-app", ClientID: "x17-sub-app"}
	require.NoError(t, db.Insert(t.Context(), app))
	grant := appGrant(t, 2, app.ID)
	restrict(3)
	err := Check(t.Context(), appReq(t, sub, 0, true, false, grant))
	require.ErrorIs(t, err, ErrAppRestricted)
	assert.Contains(t, err.Error(), "organisation org3")
	require.NoError(t, slithub_oauthapproval_model.SetState(t.Context(), 6, app.ID, slithub_oauthapproval_model.StateApproved, 2))
	assert.ErrorIs(t, Check(t.Context(), appReq(t, sub, 0, true, false, grant)), ErrAppRestricted, "the subgroup's approval alone")
	require.NoError(t, slithub_oauthapproval_model.SetState(t.Context(), 3, app.ID, slithub_oauthapproval_model.StateApproved, 2))
	assert.NoError(t, Check(t.Context(), appReq(t, sub, 0, true, false, grant)), "approved by the restricting top")
}

// Each restricting level is satisfied by its own or an ancestor's ownership or by its approval (contract X17 4.8).
func TestRestrictingLevelOwnedOrApprovedPasses(t *testing.T) {
	prepareApps(t)
	grouptree.Replace([]grouptree.Node{{OrgID: 6, ParentID: 3}}, map[int64]string{3: "org3"}, nil)
	sub := user(t, 6)
	restrict(3, 6)
	top := &auth.OAuth2Application{UID: 3, Name: "top-app", ClientID: "x17-top-app"}
	require.NoError(t, db.Insert(t.Context(), top))
	assert.NoError(t, Check(t.Context(), appReq(t, sub, 0, true, false, appGrant(t, 2, top.ID))), "the top's application passes both")

	subApp := &auth.OAuth2Application{UID: 6, Name: "sub-app2", ClientID: "x17-sub-app2"}
	require.NoError(t, db.Insert(t.Context(), subApp))
	g := appGrant(t, 2, subApp.ID)
	assert.ErrorIs(t, Check(t.Context(), appReq(t, sub, 0, true, false, g)), ErrAppRestricted)
	require.NoError(t, slithub_oauthapproval_model.SetState(t.Context(), 3, subApp.ID, slithub_oauthapproval_model.StateApproved, 2))
	assert.NoError(t, Check(t.Context(), appReq(t, sub, 0, true, false, g)), "the subgroup's application needs the top's approval only")

	inst := &auth.OAuth2Application{UID: 0, Name: "inst-app", ClientID: "x17-inst-app"}
	require.NoError(t, db.Insert(t.Context(), inst))
	ig := appGrant(t, 2, inst.ID)
	require.NoError(t, slithub_oauthapproval_model.SetState(t.Context(), 3, inst.ID, slithub_oauthapproval_model.StateApproved, 2))
	err := Check(t.Context(), appReq(t, sub, 0, true, false, ig))
	require.ErrorIs(t, err, ErrAppRestricted, "an instance application needs both")
	assert.Contains(t, err.Error(), "organisation org6")
	require.NoError(t, slithub_oauthapproval_model.SetState(t.Context(), 6, inst.ID, slithub_oauthapproval_model.StateApproved, 2))
	assert.NoError(t, Check(t.Context(), appReq(t, sub, 0, true, false, ig)))
}

func TestRepoRefusalAppRestrictedHidesPrivateRepo(t *testing.T) {
	prepareApps(t)
	grant := appGrant(t, 2, 1)
	data := map[string]any{middleware.ContextDataKeyAuthCredential: "oauth2-grant:" + strconv.FormatInt(grant, 10)}
	restrict(3)
	code, _ := RepoRefusal(t.Context(), data, user(t, 2), 3, 3, true, true)
	assert.Equal(t, http.StatusNotFound, code, "CanSeeRepo unset")
	CanSeeRepo = func(context.Context, *user_model.User, int64) bool { return false }
	code, _ = RepoRefusal(t.Context(), data, user(t, 2), 3, 3, true, true)
	assert.Equal(t, http.StatusNotFound, code, "no unit access")
	CanSeeRepo = func(context.Context, *user_model.User, int64) bool { return true }
	code, msg := RepoRefusal(t.Context(), data, user(t, 2), 3, 3, true, true)
	assert.Equal(t, http.StatusForbidden, code, "unit access")
	assert.Contains(t, msg, "org3")
	CanSeeRepo = nil
	code, _ = RepoRefusal(t.Context(), data, user(t, 2), 3, 32, false, false)
	assert.Equal(t, http.StatusForbidden, code, "a write to a public repository")
	require.NoError(t, slithub_repovisibility_model.SetInternal(t.Context(), 32, true))
	defer func() { require.NoError(t, slithub_repovisibility_model.SetInternal(t.Context(), 32, false)) }()
	CanSeeRepo = func(context.Context, *user_model.User, int64) bool { return false }
	code, _ = RepoRefusal(t.Context(), data, user(t, 2), 3, 32, false, false)
	assert.Equal(t, http.StatusNotFound, code, "an internal repository the doer cannot see") // slithub: BR-REPO-01-029
	assert.True(t, errors.Is(&AppRestrictedError{}, ErrAppRestricted))
}
