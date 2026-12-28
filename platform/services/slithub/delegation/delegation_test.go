// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package delegation

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/slithub/serviceaccount"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// org3: user2 owns it, user4 is a member, user5 is neither; user5 plays the org-level service account of org3.
func prepare(t *testing.T) (owner, member, sa, org *user_model.User) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	require.NoError(t, serviceaccount.Insert(t.Context(), &serviceaccount.ServiceAccount{UserID: 5, Level: serviceaccount.LevelOrg, OrgID: 3, CreatedBy: 2}))
	load := func(id int64) *user_model.User { return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}) }
	return load(2), load(4), load(5), load(3)
}

func count(t *testing.T, a audit_model.Action) int64 {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(a)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

func TestSetGrant(t *testing.T) {
	owner, member, sa, org := prepare(t)
	assert.ErrorIs(t, SetGrant(t.Context(), member, org, sa.Name, true), util.ErrPermissionDenied)
	assert.ErrorIs(t, SetGrant(t.Context(), owner, org, "user4", true), util.ErrNotExist, "not a service account of the org")
	require.NoError(t, SetGrant(t.Context(), owner, org, sa.Name, true))
	require.NoError(t, SetGrant(t.Context(), owner, org, sa.Name, true)) // unchanged: no second event
	assert.EqualValues(t, 1, count(t, ActionDelegationGrant))
	_, g, err := GetGrant(t.Context(), owner, org, sa.Name)
	require.NoError(t, err)
	require.NotNil(t, g)
	require.NoError(t, SetGrant(t.Context(), owner, org, sa.Name, false))
	assert.EqualValues(t, 1, count(t, ActionDelegationRevoke))
}

func TestSetConsent(t *testing.T) {
	_, member, sa, org := prepare(t)
	assert.ErrorIs(t, SetConsent(t.Context(), sa, org.Name, true), util.ErrPermissionDenied, "a service account cannot consent")
	assert.ErrorIs(t, SetConsent(t.Context(), member, "no-such-org", true), util.ErrNotExist)
	user8 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8})
	err := SetConsent(t.Context(), user8, org.Name, true)
	assert.ErrorIs(t, err, util.ErrInvalidArgument)
	assert.ErrorContains(t, err, "rule member")
	require.NoError(t, SetConsent(t.Context(), member, org.Name, true))
	assert.EqualValues(t, 1, count(t, ActionDelegationConsent))
	list, total, err := ListConsents(t.Context(), member, db.ListOptions{Page: 1, PageSize: 2})
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	assert.Equal(t, org.Name, list[0].Org)
	require.NoError(t, SetConsent(t.Context(), member, org.Name, false))
	assert.EqualValues(t, 1, count(t, ActionDelegationWithdraw))
}

func TestDelegateSudoRefusals(t *testing.T) {
	owner, member, sa, org := prepare(t)
	_, _, ok, err := Resolve(t.Context(), sa, "access-token:1", member.Name)
	require.NoError(t, err)
	assert.False(t, ok, "no grant: the upstream rule applies")

	require.NoError(t, SetGrant(t.Context(), owner, org, sa.Name, true))
	_, _, ok, err = Resolve(t.Context(), sa, "access-token:1", member.Name)
	assert.True(t, ok)
	assert.ErrorContains(t, err, "rule consent")
	require.NoError(t, SetConsent(t.Context(), member, org.Name, true))

	_, _, _, err = Resolve(t.Context(), sa, "", member.Name)
	assert.ErrorContains(t, err, "rule token", "a password credential is refused")
	_, _, _, err = Resolve(t.Context(), sa, "access-token:1", "user1")
	assert.ErrorContains(t, err, "rule target", "an administrator is never a target")
	_, _, _, err = Resolve(t.Context(), sa, "access-token:1", org.Name)
	assert.ErrorContains(t, err, "rule target", "an organisation is never a target")
	_, _, _, err = Resolve(t.Context(), sa, "access-token:1", "nobody-here")
	assert.ErrorIs(t, err, util.ErrNotExist)
	for _, col := range []string{"prohibit_login", "is_active"} {
		flip := func() { // blocked: prohibit_login true; inactive: is_active false; a second call restores
			member.ProhibitLogin = member.ProhibitLogin != (col == "prohibit_login")
			member.IsActive = member.IsActive != (col == "is_active")
			require.NoError(t, user_model.UpdateUserCols(t.Context(), member, col))
		}
		flip()
		_, _, _, err = Resolve(t.Context(), sa, "access-token:1", member.Name)
		assert.ErrorIs(t, err, util.ErrPermissionDenied, col)
		assert.ErrorContains(t, err, "rule target", "a blocked or inactive member is never a target (%s)", col)
		flip()
	}

	got, g, ok, err := Resolve(t.Context(), sa, "access-token:1", member.Name)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, member.ID, got.ID)
	assert.Equal(t, org.ID, g.OrgID)
}

// TestResolveRefusesAuditorAndManaged (X15-11 (d), D-145): an auditor and a managed member whose tokens are off are
// never targets.
func TestResolveRefusesAuditorAndManaged(t *testing.T) {
	owner, member, sa, org := prepare(t)
	ctx := t.Context()
	require.NoError(t, SetGrant(ctx, owner, org, sa.Name, true))
	require.NoError(t, SetConsent(ctx, member, org.Name, true))
	_, _, _, err := Resolve(ctx, sa, "access-token:1", member.Name)
	require.NoError(t, err, "control: the member resolves")

	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, member.ID, true))
	_, _, ok, err := Resolve(ctx, sa, "access-token:1", member.Name)
	assert.True(t, ok)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.ErrorContains(t, err, "rule target", "an auditor is never a target")
	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, member.ID, false))

	_, err = db.GetEngine(ctx).Exec("INSERT INTO login_source (id, type, name, is_active, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, ?, 0, 0)", 961, auth.SAML, "saml-x16d", true, `{"OrgID":0}`)
	require.NoError(t, err)
	member.LoginType, member.LoginSource = auth.SAML, 961
	require.NoError(t, user_model.UpdateUserCols(ctx, member, "login_type", "login_source"))
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyTokenPolicyManagedUsers, Value: true}})
	_, _, _, err = Resolve(ctx, sa, "access-token:1", member.Name)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.ErrorContains(t, err, "rule target", "a managed member whose tokens are off is never a target")
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyTokenPolicyManagedUsers, Value: false}})
	got, _, _, err := Resolve(ctx, sa, "access-token:1", member.Name)
	require.NoError(t, err)
	assert.Equal(t, member.ID, got.ID)
}

func TestDelegatedTargets(t *testing.T) {
	assert.True(t, InGrantSubtree(3, 3))
	assert.False(t, InGrantSubtree(3, 6), "another organisation")
}
