// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package tokenscope

import (
	"net/http"
	"testing"

	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/web/middleware"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepoRefusal(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u2 := user(t, 2)
	// fixtures: user2/repo1 (ID 1) is public, user2/repo2 (ID 2) is private
	require.NoError(t, SaveRestriction(ctx, &Restriction{TokenID: 3, OwnerID: 2, RepoIDs: []int64{1}}))
	token := map[string]any{middleware.ContextDataKeyAuthCredential: "access-token:3"}

	code, _ := RepoRefusal(ctx, token, u2, 2, 2, true, true)
	assert.Equal(t, http.StatusNotFound, code, "another repository of the same owner")
	code, _ = RepoRefusal(ctx, token, u2, 2, 1, false, true)
	assert.Zero(t, code, "the repository of the restriction")
	code, _ = RepoRefusal(ctx, map[string]any{}, u2, 2, 2, true, true)
	assert.Zero(t, code, "no credential: session or anonymous")
	code, _ = RepoRefusal(ctx, map[string]any{middleware.ContextDataKeyAuthCredential: "oauth2-grant:3"}, u2, 2, 2, true, true)
	assert.Zero(t, code, "not an access token")
}

func TestCredentialHelpers(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	cred := func(v string) map[string]any { return map[string]any{middleware.ContextDataKeyAuthCredential: v} }
	assert.EqualValues(t, 7, CredentialTokenID(cred("access-token:7")))
	assert.Zero(t, CredentialTokenID(cred("oauth2-grant:7")))
	assert.Zero(t, CredentialTokenID(map[string]any{}))

	require.NoError(t, SaveRestriction(ctx, &Restriction{TokenID: 3, OwnerID: 2}))
	assert.True(t, RestrictedCredential(ctx, cred("access-token:3")), "a token with a restriction row")
	assert.False(t, RestrictedCredential(ctx, cred("access-token:1")), "a token without a row")
	assert.False(t, RestrictedCredential(ctx, map[string]any{}), "no access token")
	assert.False(t, OwnerOutside(ctx, cred("access-token:3"), 2, true), "the restriction owner")
	assert.True(t, OwnerOutside(ctx, cred("access-token:3"), 3, true), "another owner")
	assert.False(t, OwnerOutside(ctx, cred("access-token:1"), 3, true), "a token without a row")
}

// TestCheckedCredentialOAuth2Grant (adv[7]): an OAuth2 grant is checked like an access token without a restriction row.
func TestCheckedCredentialOAuth2Grant(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	cred := func(v string) map[string]any { return map[string]any{middleware.ContextDataKeyAuthCredential: v} }
	id, checked := CheckedCredential(cred("oauth2-grant:7"))
	assert.Zero(t, id)
	assert.True(t, checked)
	id, checked = CheckedCredential(cred("access-token:7"))
	assert.EqualValues(t, 7, id)
	assert.True(t, checked)
	id, checked = CheckedCredential(map[string]any{})
	assert.Zero(t, id)
	assert.False(t, checked)

	registry.Replace([]registry.Value{val(registry.ScopeInstance, 0, registry.KeyTokenPolicyPersonal, registry.TokenPolicyBlocked)})
	code, msg := RepoRefusal(ctx, cred("oauth2-grant:1"), user(t, 2), 2, 2, true, true)
	assert.Equal(t, http.StatusUnauthorized, code)
	assert.Contains(t, msg, "token: rule token_policy: personal access tokens are blocked")
	code, _ = RepoRefusal(ctx, cred("oauth2-grant:1"), user(t, 2), 2, 1, false, true)
	assert.Zero(t, code, "public repository read")
}

// TestRepoSetRestrictionReadsOwnerTargets (A-131 D-79): a selected-repositories restriction admits owner targets for
// reads only; an owner-only restriction admits them for both.
func TestRepoSetRestrictionReadsOwnerTargets(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	u2, org3 := user(t, 2), user(t, 3)
	require.NoError(t, SaveRestriction(ctx, &Restriction{TokenID: 3, OwnerID: 3, RepoIDs: []int64{3}}))
	assert.NoError(t, Check(ctx, Request{TokenID: 3, Doer: u2, Owner: org3, Read: true}))
	assert.ErrorIs(t, Check(ctx, Request{TokenID: 3, Doer: u2, Owner: org3}), ErrOutside)
	require.NoError(t, SaveRestriction(ctx, &Restriction{TokenID: 3, OwnerID: 3}))
	assert.NoError(t, Check(ctx, Request{TokenID: 3, Doer: u2, Owner: org3, Read: true}))
	assert.NoError(t, Check(ctx, Request{TokenID: 3, Doer: u2, Owner: org3}))
}
