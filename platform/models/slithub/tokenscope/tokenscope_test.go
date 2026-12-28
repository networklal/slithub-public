// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package tokenscope

import (
	"errors"
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, bean := range []any{new(Restriction), new(RestrictionRepo), new(ResourceToken)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	t.Cleanup(func() { registry.Replace(nil) })
}

func user(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func val(kind registry.ScopeKind, id int64, key string, v any) registry.Value {
	return registry.Value{ScopeKind: kind, ScopeID: id, Key: key, Value: v}
}

func TestEffectivePolicy(t *testing.T) {
	t.Cleanup(func() { registry.Replace(nil); grouptree.Replace(nil, nil, nil) })
	key := registry.KeyTokenPolicyPersonal
	registry.Replace(nil)
	assert.Equal(t, registry.TokenPolicyAllowed, Effective(TypePersonal, 3), "no rows: allowed")
	registry.Replace([]registry.Value{val(registry.ScopeInstance, 0, key, registry.TokenPolicyLowerDecides), val(registry.ScopeOrg, 3, key, registry.TokenPolicyBlocked)})
	assert.Equal(t, registry.TokenPolicyBlocked, Effective(TypePersonal, 3))
	assert.Equal(t, registry.TokenPolicyAllowed, Effective(TypePersonal, 0), "a user owner sees the instance only")
	registry.Replace([]registry.Value{val(registry.ScopeInstance, 0, key, registry.TokenPolicyAllowed), val(registry.ScopeOrg, 3, key, registry.TokenPolicyBlocked)})
	assert.Equal(t, registry.TokenPolicyAllowed, Effective(TypePersonal, 3), "a higher allowed fixes the value")
	registry.Replace([]registry.Value{val(registry.ScopeInstance, 0, key, registry.TokenPolicyBlocked), val(registry.ScopeOrg, 3, key, registry.TokenPolicyAllowed)})
	assert.Equal(t, registry.TokenPolicyBlocked, Effective(TypePersonal, 3), "a lower level cannot loosen")
	grouptree.Replace([]grouptree.Node{{OrgID: 6, ParentID: 3, Segment: "org6", Depth: 2}}, map[int64]string{3: "org3"}, nil) // org6 is a subgroup of org3
	registry.Replace([]registry.Value{val(registry.ScopeOrg, 3, key, registry.TokenPolicyBlocked)})
	assert.Equal(t, registry.TokenPolicyBlocked, Effective(TypePersonal, 6), "a group ancestor blocks a subgroup")
	assert.Equal(t, registry.TokenPolicyBlocked, AboveOrg(TypePersonal, 6))
	assert.Empty(t, AboveOrg(TypePersonal, 3))
}

func TestCheckRestriction(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u2, org3 := user(t, 2), user(t, 3)
	require.NoError(t, SaveRestriction(ctx, &Restriction{TokenID: 3, OwnerID: 2, RepoIDs: []int64{1}}))
	r, err := GetRestriction(ctx, 3)
	require.NoError(t, err)
	assert.Equal(t, []int64{1}, r.RepoIDs)
	assert.NoError(t, Check(ctx, Request{TokenID: 3, Doer: u2, Owner: u2, RepoID: 1}))
	assert.ErrorIs(t, Check(ctx, Request{TokenID: 3, Doer: u2, Owner: u2, RepoID: 2, RepoPrivate: true}), ErrOutside)
	assert.ErrorIs(t, Check(ctx, Request{TokenID: 3, Doer: u2, Owner: org3}), ErrOutside, "organisation target")
	require.NoError(t, SaveRestriction(ctx, &Restriction{TokenID: 3, OwnerID: 3}))
	assert.NoError(t, Check(ctx, Request{TokenID: 3, Doer: u2, Owner: org3, RepoID: 3, RepoPrivate: true}), "owner only")
	assert.ErrorIs(t, Check(ctx, Request{TokenID: 3, Doer: u2, Owner: u2, RepoID: 1}), ErrOutside)
	typ, err := TokenType(ctx, u2, 3)
	require.NoError(t, err)
	assert.Equal(t, TypeFineGrained, typ)
}

func TestCheckPublicRead(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u2, org3, limited := user(t, 2), user(t, 3), user(t, 22)
	key := registry.KeyTokenPolicyPersonal
	registry.Replace([]registry.Value{val(registry.ScopeInstance, 0, key, registry.TokenPolicyBlocked)})
	assert.NoError(t, Check(ctx, Request{TokenID: 3, Doer: u2, Owner: u2, RepoID: 1, Read: true}), "public repository of a public owner")
	assert.NoError(t, Check(ctx, Request{TokenID: 3, Doer: u2, Owner: org3, Read: true, Route: "/api/v1/orgs/{org}"}))
	assert.ErrorIs(t, Check(ctx, Request{TokenID: 3, Doer: u2, Owner: org3, Read: true, Route: "/api/v1/orgs/{org}/hooks"}), ErrBlocked)
	assert.ErrorIs(t, Check(ctx, Request{TokenID: 3, Doer: u2, Owner: org3, Read: true}), ErrBlocked, "empty route")
	assert.ErrorIs(t, Check(ctx, Request{TokenID: 3, Doer: u2, Owner: u2, RepoID: 1}), ErrBlocked, "write")
	assert.ErrorIs(t, Check(ctx, Request{TokenID: 3, Doer: u2, Owner: org3, RepoID: 3, RepoPrivate: true, Read: true}), ErrBlocked)
	assert.ErrorIs(t, Check(ctx, Request{TokenID: 3, Doer: u2, Owner: limited, Read: true, Route: "/api/v1/orgs/{org}"}), ErrBlocked)
	require.NoError(t, SaveRestriction(ctx, &Restriction{TokenID: 3, OwnerID: 3}))
	assert.ErrorIs(t, Check(ctx, Request{TokenID: 3, Doer: u2, Owner: u2, RepoID: 1, Read: true}), ErrOutside, "restriction still applies")
}

func TestTokenType(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	bot := &user_model.User{ID: 900, Type: user_model.UserTypeBot}
	typ, err := TokenType(ctx, user(t, 2), 3)
	require.NoError(t, err)
	assert.Equal(t, TypePersonal, typ)
	typ, err = TokenType(ctx, bot, 0)
	require.NoError(t, err)
	assert.Equal(t, TypeServiceAccount, typ, "a plain bot or S15 service account")
	require.NoError(t, InsertResourceToken(ctx, &ResourceToken{UserID: 900, Kind: KindProject, Role: RoleReporter, RepoID: 1, CreatedBy: 2}))
	typ, err = TokenType(ctx, bot, 0)
	require.NoError(t, err)
	assert.Equal(t, TypeProject, typ)
	rows, n, err := ListResourceTokens(ctx, KindProject, 1, db.ListOptions{})
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	assert.Equal(t, RoleReporter, rows[0].Role)
}

func TestManagedDisabled(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	insert := func(id int64, cfg string) {
		_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (id, type, name, is_active, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, ?, 0, 0)", id, auth.SAML, "saml"+cfg, true, cfg)
		require.NoError(t, err)
	}
	insert(901, `{"OrgID":3}`)
	insert(902, `{"OrgID":0}`)
	orgUser := &user_model.User{ID: 950, LoginType: auth.SAML, LoginSource: 901}
	instUser := &user_model.User{ID: 951, LoginType: auth.SAML, LoginSource: 902}
	key := registry.KeyTokenPolicyManagedUsers
	registry.Replace([]registry.Value{val(registry.ScopeOrg, 3, key, true)})
	off, _, err := ManagedDisabled(ctx, orgUser)
	require.NoError(t, err)
	assert.True(t, off)
	assert.ErrorIs(t, ManagedError(ctx, orgUser), ErrBlocked)
	registry.Replace([]registry.Value{val(registry.ScopeInstance, 0, key, true)})
	off, _, _ = ManagedDisabled(ctx, instUser)
	assert.True(t, off)
	off, _, _ = ManagedDisabled(ctx, orgUser)
	assert.False(t, off, "no cascade from the instance row")
	off, _, _ = ManagedDisabled(ctx, user(t, 2))
	assert.False(t, off, "a plain user")
	off, _, _ = ManagedDisabled(ctx, &user_model.User{ID: 952, Type: user_model.UserTypeBot})
	assert.False(t, off, "a bot")
}

func TestDeleteUserRows(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	require.NoError(t, SaveRestriction(ctx, &Restriction{TokenID: 3, OwnerID: 2, RepoIDs: []int64{1, 2}}))
	require.NoError(t, SaveRestriction(ctx, &Restriction{TokenID: 1, OwnerID: 1}))
	require.NoError(t, InsertResourceToken(ctx, &ResourceToken{UserID: 2, Kind: KindGroup, Role: RoleReporter, OrgID: 3, CreatedBy: 1}))
	n, err := DeleteUserRows(ctx, 2)
	require.NoError(t, err)
	assert.EqualValues(t, 4, n)
	r, err := GetRestriction(ctx, 1)
	require.NoError(t, err)
	assert.NotNil(t, r, "another user's restriction stays")
	assert.True(t, errors.Is(Check(ctx, Request{TokenID: 1, Doer: user(t, 1), Owner: user(t, 2), RepoID: 1}), ErrOutside))
}

func TestManagedDisabledSCIMUser(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	m := &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindUser, LocalID: 4, UserName: "user4"}
	require.NoError(t, slithub_scim_model.Insert(ctx, m))
	t.Cleanup(func() { _ = slithub_scim_model.Delete(ctx, m.ID) })
	key := registry.KeyTokenPolicyManagedUsers
	registry.Replace([]registry.Value{val(registry.ScopeInstance, 0, key, true)})
	off, by, err := ManagedDisabled(ctx, user(t, 4))
	require.NoError(t, err)
	assert.True(t, off)
	assert.Equal(t, "the instance", by)
	assert.ErrorIs(t, ManagedError(ctx, user(t, 4)), ErrBlocked)
	off, _, _ = ManagedDisabled(ctx, user(t, 5))
	assert.False(t, off, "no SCIM row")
	registry.Replace(nil)
	off, _, _ = ManagedDisabled(ctx, user(t, 4))
	assert.False(t, off, "instance row absent")
}

// TestPublicReadInternal: a read of an internal repository is not a public read (hook 17). // slithub: BR-REPO-01-029
func TestPublicReadInternal(t *testing.T) { // slithub: BR-REPO-01-029
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{val(registry.ScopeInstance, 0, registry.KeyTokenPolicyPersonal, registry.TokenPolicyBlocked)})
	u2 := user(t, 2)
	req := Request{TokenID: 3, Doer: u2, Owner: u2, RepoID: 1, Read: true}
	require.NoError(t, Check(ctx, req), "public repository")
	require.NoError(t, slithub_repovisibility_model.SetInternal(ctx, 1, true))
	defer func() { require.NoError(t, slithub_repovisibility_model.SetInternal(ctx, 1, false)) }()
	assert.ErrorIs(t, Check(ctx, req), ErrBlocked)
}
