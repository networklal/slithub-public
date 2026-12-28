// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package token

import (
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckGrant(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	normal, admin := loadUser(t, 2), loadUser(t, 1)
	assert.ErrorIs(t, CheckGrant(ctx, normal, []string{"read:admin"}), util.ErrPermissionDenied)
	assert.ErrorContains(t, CheckGrant(ctx, normal, []string{"read:user", "write:admin"}), "scopes: rule held: write:admin")
	assert.NoError(t, CheckGrant(ctx, normal, []string{"all"}), "all keeps its non-admin categories")
	assert.NoError(t, CheckGrant(ctx, admin, []string{"write:admin"}))
}

func TestRoleMode(t *testing.T) {
	for role, mode := range map[string]perm.AccessMode{
		tokenscope.RoleReporter: perm.AccessModeRead, tokenscope.RoleDeveloper: perm.AccessModeWrite, tokenscope.RoleMaintainer: perm.AccessModeAdmin,
	} {
		got, err := RoleMode(role)
		require.NoError(t, err)
		assert.Equal(t, mode, got, role)
	}
	_, err := RoleMode("superuser")
	assert.ErrorContains(t, err, "role: rule enum")
	assert.Equal(t, "read:repository,read:issue,read:package", RoleScope(tokenscope.RoleReporter))
	assert.Equal(t, "write:repository,write:issue,write:package", RoleScope(tokenscope.RoleMaintainer))
}

func TestRoleModeRoleSet(t *testing.T) {
	for role, mode := range map[string]perm.AccessMode{
		"triage": perm.AccessModeRead, "security_manager": perm.AccessModeRead, "maintain": perm.AccessModeWrite, "owner": perm.AccessModeAdmin,
	} {
		got, err := RoleMode(role)
		require.NoError(t, err)
		assert.Equal(t, mode, got, role)
	}
	for _, role := range []string{"minimal", "guest", "planner"} {
		_, err := RoleMode(role)
		assert.ErrorContains(t, err, "role: rule token_role", role)
	}
	assert.Equal(t, "read:repository,read:issue,read:package", RoleScope("triage"))
	assert.Equal(t, "write:repository,write:issue,write:package", RoleScope("owner"))
}

func TestSetRestriction(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u2 := loadUser(t, 2)
	_, err := SetRestriction(ctx, loadUser(t, 4), u2, 3, SetRestrictionOptions{Owner: "user2"})
	assert.ErrorIs(t, err, util.ErrPermissionDenied, "another user")
	_, err = SetRestriction(ctx, u2, u2, 3, SetRestrictionOptions{})
	assert.ErrorContains(t, err, "restriction: rule empty")
	_, err = SetRestriction(ctx, u2, u2, 3, SetRestrictionOptions{Owner: "user5"})
	assert.ErrorContains(t, err, "owner: rule member")
	_, err = SetRestriction(ctx, u2, u2, 3, SetRestrictionOptions{Owner: "user2", Repositories: []string{"repo4"}})
	assert.ErrorContains(t, err, "repositories: rule one_owner")
	r, err := SetRestriction(ctx, u2, u2, 3, SetRestrictionOptions{Owner: "user2", Repositories: []string{"repo1"}})
	require.NoError(t, err)
	assert.Equal(t, []int64{1}, r.RepoIDs)
	_, fields := lastEvent(t, ActionTokenRestrict)
	assert.NotNil(t, fields)
}

// TestSetRestrictionCapBeforeLookup (X11-18): the repository cap is checked before any name lookup.
func TestSetRestrictionCapBeforeLookup(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyTokenRestrictionRepos, Value: int64(2)}})
	u2 := loadUser(t, 2)
	_, err := SetRestriction(ctx, u2, u2, 3, SetRestrictionOptions{Owner: "user2", Repositories: []string{"x11b-a", "x11b-b", "x11b-c"}})
	assert.ErrorContains(t, err, "repositories: rule max")
	assert.NotContains(t, err.Error(), "rule one_owner")
}

// TestRestrictionRefusesAdminScope (A-131 D-80): a token that holds an admin scope cannot be restricted.
func TestRestrictionRefusesAdminScope(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u1 := loadUser(t, 1)
	admin := &auth_model.AccessToken{UID: 1, Name: "x11b-admin", Scope: "write:admin,read:repository"}
	require.NoError(t, auth_model.NewAccessToken(ctx, admin))
	_, err := SetRestriction(ctx, u1, u1, admin.ID, SetRestrictionOptions{Owner: "user1"})
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.ErrorContains(t, err, "scopes: rule restricted_admin: a restricted token cannot hold an admin scope")
	plain := &auth_model.AccessToken{UID: 1, Name: "x11b-plain", Scope: "read:repository"}
	require.NoError(t, auth_model.NewAccessToken(ctx, plain))
	_, err = SetRestriction(ctx, u1, u1, plain.ID, SetRestrictionOptions{Owner: "user1"})
	assert.NoError(t, err)
}

// TestSetRestrictionAdminScopeFirst (X12-05, BR-IAM-05-003 #4): the admin-scope refusal answers before the owner
// lookup, the repository cap and the name loop.
func TestSetRestrictionAdminScopeFirst(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyTokenRestrictionRepos, Value: int64(2)}})
	t.Cleanup(func() { registry.Replace(nil) })
	u1 := loadUser(t, 1)
	tok := &auth_model.AccessToken{UID: 1, Name: "x12-admin-first", Scope: "write:admin,read:repository"}
	require.NoError(t, auth_model.NewAccessToken(ctx, tok))
	_, err := SetRestriction(ctx, u1, u1, tok.ID, SetRestrictionOptions{Owner: "nobody-x12", Repositories: []string{"a", "b", "c"}})
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.ErrorContains(t, err, "rule restricted_admin")
	assert.NotContains(t, err.Error(), "rule member")
	assert.NotContains(t, err.Error(), "rule max")
}

// TestSetRestrictionNoNameOracle (X12-06, BR-IAM-05-003 #2): a non-member owner answers the same refusal whether the
// named repository exists or not.
func TestSetRestrictionNoNameOracle(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u4 := loadUser(t, 4)
	tok := &auth_model.AccessToken{UID: 4, Name: "x12-no-oracle", Scope: "read:repository"}
	require.NoError(t, auth_model.NewAccessToken(ctx, tok))
	_, errExists := SetRestriction(ctx, u4, u4, tok.ID, SetRestrictionOptions{Owner: "user2", Repositories: []string{"repo1"}})
	_, errMissing := SetRestriction(ctx, u4, u4, tok.ID, SetRestrictionOptions{Owner: "user2", Repositories: []string{"no-such-repo"}})
	for _, err := range []error{errExists, errMissing} {
		assert.ErrorIs(t, err, util.ErrUnprocessableContent)
		assert.ErrorContains(t, err, "owner: rule member: user2 ")
	}
	assert.Equal(t, errExists.Error(), errMissing.Error())
	_, err := SetRestriction(ctx, u4, u4, tok.ID, SetRestrictionOptions{Owner: "user4", Repositories: []string{"no-such-repo"}})
	assert.ErrorContains(t, err, "rule one_owner")
}

// TestListResourceTokens (X11-37): the bots of a repository, newest first, for a maintainer only.
func TestListResourceTokens(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	for i, name := range []string{"x11b-bot-old", "x11b-bot-new"} {
		bot := &user_model.User{Name: name, LowerName: name, Email: name + "@noreply.example.org", Type: user_model.UserTypeBot, IsActive: true}
		require.NoError(t, db.Insert(ctx, bot))
		require.NoError(t, tokenscope.InsertResourceToken(ctx, &tokenscope.ResourceToken{UserID: bot.ID, Kind: tokenscope.KindProject,
			Role: tokenscope.RoleReporter, RepoID: 1, CreatedBy: 2, CreatedUnix: timeutil.TimeStamp(1000 + i)}))
	}
	views, n, err := ListResourceTokens(ctx, loadUser(t, 2), tokenscope.KindProject, repo, nil, db.ListOptions{})
	require.NoError(t, err)
	assert.EqualValues(t, 2, n)
	require.Len(t, views, 2)
	assert.Equal(t, "x11b-bot-new", views[0].Bot.Name)
	assert.Equal(t, "x11b-bot-old", views[1].Bot.Name)
	_, _, err = ListResourceTokens(ctx, loadUser(t, 4), tokenscope.KindProject, repo, nil, db.ListOptions{})
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.ErrorContains(t, err, "role: rule maintainer")
}

// X13-08, A-143: a missing, a foreign and an unreadable repository answer one text that names no repository.
func TestRestrictionRefusalOneText(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u4 := loadUser(t, 4) // member of organisation 3 through team 2, which reaches repository 3 only
	errs := make([]string, 0, 4)
	for _, id := range []int64{999999, 1, 5} { // missing, of user 2, private repository 5 of organisation 3
		err := ValidateRestriction(ctx, u4, &tokenscope.Restriction{OwnerID: 3, RepoIDs: []int64{id}}, "read:repository")
		require.ErrorIs(t, err, util.ErrUnprocessableContent, "repository %d", id)
		errs = append(errs, err.Error())
	}
	tok := newToken(t, 4, "x13-08")
	_, err := SetRestriction(ctx, u4, u4, tok.ID, SetRestrictionOptions{Owner: "org3", Repositories: []string{"no-such-repo"}})
	require.ErrorIs(t, err, util.ErrUnprocessableContent)
	errs = append(errs, err.Error())
	for _, e := range errs {
		assert.Equal(t, errs[0], e)
		assert.Contains(t, e, "rule one_owner")
		for _, name := range []string{"repo1", "repo5", "no-such-repo"} {
			assert.NotContains(t, e, name)
		}
	}
	require.NoError(t, ValidateRestriction(ctx, u4, &tokenscope.Restriction{OwnerID: 3, RepoIDs: []int64{3}}, "read:repository"), "control: a readable repository")
}

// TestRestrictionOwnerOutsideOneText (X15-23 b, D-5): an owner ID outside the token owner's set answers one text
// that names no account, whether the ID is missing, a private organisation or a foreign user.
func TestRestrictionOwnerOutsideOneText(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u4 := loadUser(t, 4)
	var texts []string
	for _, id := range []int64{999999, 23, 5} {
		err := ValidateRestriction(ctx, u4, &tokenscope.Restriction{OwnerID: id}, "read:repository")
		require.ErrorIs(t, err, util.ErrUnprocessableContent)
		assert.ErrorContains(t, err, "owner: rule member")
		for _, n := range []string{"privated_org", loadUser(t, 5).Name, "#0"} {
			assert.NotContains(t, err.Error(), n)
		}
		texts = append(texts, err.Error())
	}
	assert.Equal(t, texts[0], texts[1])
	assert.Equal(t, texts[0], texts[2])
}
