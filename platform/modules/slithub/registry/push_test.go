// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCopiedResolveNoCascade(t *testing.T) {
	t.Cleanup(func() { Replace(nil) })
	key := KeyPushCommitMessagePattern
	repo := Scope{Kind: ScopeRepo, ID: 5, OrgID: 3}
	Replace([]Value{
		{ScopeKind: ScopeInstance, Key: key, Value: "^a", Locked: true},
		{ScopeKind: ScopeOrg, ScopeID: 3, Key: key, Value: "^b"},
	})
	e := Resolve(key, repo)
	assert.Equal(t, "^a", e.Value)
	assert.Equal(t, ScopeInstance, e.Source)
	assert.Equal(t, ScopeInstance, e.LockedAt)
	assert.Nil(t, e.Current)
	assert.Equal(t, "^a", Resolve(key, Scope{Kind: ScopeOrg, ID: 3, OrgID: 3}).Value)

	Replace([]Value{{ScopeKind: ScopeRepo, ScopeID: 5, Key: key, Value: "^c"}})
	assert.Equal(t, "^c", Resolve(key, repo).Value)
}

func TestCopiedLockable(t *testing.T) {
	n := 0
	for _, e := range Entries() {
		if e.Copied {
			n++
			assert.Equal(t, e.Key != KeyLinksCompany, e.Lockable, e.Key)                                                                                                                                                                                                                                               // slithub: BR-PLANS-01-014 (D3)
			assert.True(t, e.Key == KeyLinksCompany || strings.HasPrefix(e.Key, "push.") || e.Key == KeyCodeownersAutoRequest || e.Key == KeyApprovalsPreventAuthor || e.Key == KeyApprovalsKeepOnPush || e.Key == KeyActionsPullProtected || e.Key == KeyAutomergeEnabled || e.Key == KeyMergeThreadsResolved, e.Key) // slithub: BR-CR-05-014
		}
		if strings.HasPrefix(e.Key, "push.") {
			assert.True(t, e.Lockable, e.Key)
		}
	}
	assert.Equal(t, 17, n) // links.company (W18-PLANS01b), push rules, push.secret_bypass (W18-CR07 D5), codeowners.auto_request, the two approvals switches (W18-CR04a D6), actions.pull_protected_variables_runners (W18-CR0608 D6), push.reject_partial_signatures (W18-REPO06c), automerge.enabled (W18-CR05a) and merge.threads_resolved (W18-CR04b D7)
	e, ok := Lookup(KeyPushMaxFileSizeMB)
	require.True(t, ok)
	assert.True(t, e.AdminOnly)
}

func TestSecretBypassEntry(t *testing.T) {
	t.Cleanup(func() { Replace(nil) })
	Replace(nil)
	e, ok := Lookup(KeyPushSecretBypass)
	require.True(t, ok)
	assert.Equal(t, []string{"admins", "writers", "nobody"}, e.Enum)
	assert.Equal(t, "admins", e.Default())
	assert.Equal(t, []ScopeKind{ScopeInstance, ScopeOrg, ScopeRepo}, e.Scopes)
	assert.True(t, e.Copied)
	assert.True(t, e.Lockable)
	assert.False(t, e.AdminOnly)
	for _, v := range []string{"admins", "writers", "nobody"} {
		_, err := Validate(e, ScopeRepo, v)
		assert.NoError(t, err, v)
	}
	_, err := Validate(e, ScopeRepo, "everyone")
	assert.Error(t, err)
}

func TestPushCheck(t *testing.T) {
	t.Cleanup(func() { Replace(nil) })
	Replace(nil)
	val := func(key string, v any) error {
		e, ok := Lookup(key)
		require.True(t, ok)
		_, err := Validate(e, ScopeRepo, v)
		return err
	}
	assert.ErrorContains(t, val(KeyPushCommitMessagePattern, "(?=x)"), "value: rule pattern: ")
	assert.ErrorContains(t, val(KeyPushBranchNamePattern, strings.Repeat("a", 512)), "value: rule pattern_length: ")
	assert.NoError(t, val(KeyPushBranchNamePattern, strings.Repeat("a", 511)))
	assert.ErrorContains(t, val(KeyPushAuthorEmailDomains, "a@b"), "value: rule domain: ")
	assert.ErrorContains(t, val(KeyPushAuthorEmailDomains, "a.com,"), "value: rule domain: ")
	assert.NoError(t, val(KeyPushAuthorEmailDomains, "a.com,b.org"))
	assert.NoError(t, val(KeyPushForbiddenFileNames, ""))

	Replace([]Value{{ScopeKind: ScopeInstance, Key: KeyPushPatternMaxLength, Value: int64(3)}})
	assert.ErrorContains(t, val(KeyPushForbiddenFileNames, "abcd"), "rule pattern_length")
}

func TestSecretFilesAndCodeownersEntries(t *testing.T) { // slithub: BR-REPO-06-005, BR-REPO-06-015
	e, ok := Lookup(KeyPushRejectSecretFiles)
	require.True(t, ok)
	assert.Equal(t, KindSwitch, e.Kind)
	assert.True(t, e.Copied)
	assert.True(t, e.Lockable)
	assert.Equal(t, []ScopeKind{ScopeInstance, ScopeOrg, ScopeRepo}, e.Scopes)
	assert.Equal(t, false, e.Default())

	e, ok = Lookup(KeyCodeownersMaxBytes)
	require.True(t, ok)
	assert.Equal(t, int64(3145728), e.Default())
	assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
	assert.False(t, e.Lockable)
	_, err := Validate(e, ScopeInstance, int64(0))
	assert.Error(t, err)
	_, err = Validate(e, ScopeInstance, int64(104857601))
	assert.Error(t, err)
	_, err = Validate(e, ScopeInstance, int64(4096))
	assert.NoError(t, err)
}

func TestRejectPartialSignaturesEntry(t *testing.T) { // slithub: BR-REPO-06-009
	e, ok := Lookup(KeyPushRejectPartialSignatures)
	require.True(t, ok)
	assert.Equal(t, KindSwitch, e.Kind)
	assert.Equal(t, []ScopeKind{ScopeInstance, ScopeOrg, ScopeRepo}, e.Scopes)
	assert.True(t, e.Copied)
	assert.True(t, e.Lockable)
	assert.Equal(t, false, e.Default())
}
