// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth

import (
	"sync"
	"testing"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepareS4(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{
		new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor),
		new(slithub_setting_model.Setting), new(slithub_signin_model.TwofactorGrace), new(slithub_signin_model.SigninLock),
	} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	require.NoError(t, slithub_setting_model.Load(t.Context()))
	t.Cleanup(func() { registry.Replace(nil) })
}

func countEvents(t *testing.T, action audit_model.Action) int {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return int(n)
}

func TestDisableTwoFactor(t *testing.T) {
	prepareS4(t)
	ctx := t.Context()
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}) // fixture password "password"
	tf := &auth_model.TwoFactor{UID: u.ID}
	require.NoError(t, tf.SetSecret("test-secret"))
	require.NoError(t, auth_model.NewTwoFactor(ctx, tf))
	_, err := auth_model.CreateCredential(ctx, u.ID, "key", &webauthn.Credential{ID: []byte("s4-cred")})
	require.NoError(t, err)

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorRequired, Value: registry.TwofactorAll}})
	_, err = DisableTwoFactor(ctx, u, "password", "")
	assert.ErrorIs(t, err, ErrTwoFactorRequired)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	registry.Replace(nil)

	ok, err := DisableTwoFactor(ctx, u, "wrong", "")
	require.NoError(t, err)
	assert.False(t, ok)

	ok, err = DisableTwoFactor(ctx, u, "password", "")
	require.NoError(t, err)
	assert.True(t, ok)
	has, err := auth_model.HasTwoFactorOrWebAuthn(ctx, u.ID)
	require.NoError(t, err)
	assert.False(t, has, "TOTP and WebAuthn are gone")
	assert.Equal(t, 1, countEvents(t, audit_model.UserTwoFactorDisable))
}

func TestWebauthnDeleteOfLastFactorRefusedUnderTwoFactorRequirement(t *testing.T) {
	prepareS4(t)
	ctx := t.Context()
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}) // fixture password "password"
	k1, err := auth_model.CreateCredential(ctx, u.ID, "k1", &webauthn.Credential{ID: []byte("x4-k1")})
	require.NoError(t, err)
	all := []registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorRequired, Value: registry.TwofactorAll}}

	registry.Replace(all)
	_, err = DeleteWebAuthnCredential(ctx, u, k1.ID, "password", "")
	assert.ErrorIs(t, err, ErrLastFactorRequired)
	unittest.AssertExistsAndLoadBean(t, &auth_model.WebAuthnCredential{ID: k1.ID})
	assert.Zero(t, countEvents(t, audit_model.UserWebAuthRemove))

	tf := &auth_model.TwoFactor{UID: u.ID}
	require.NoError(t, tf.SetSecret("test-secret"))
	require.NoError(t, auth_model.NewTwoFactor(ctx, tf))
	ok, err := DeleteWebAuthnCredential(ctx, u, k1.ID, "password", "")
	require.NoError(t, err)
	assert.True(t, ok, "with TOTP the key is not the last factor")
	require.NoError(t, auth_model.DeleteTwoFactorByID(ctx, tf.ID, u.ID))

	registry.Replace(nil)
	k2, err := auth_model.CreateCredential(ctx, u.ID, "k2", &webauthn.Credential{ID: []byte("x4-k2")})
	require.NoError(t, err)
	ok, err = DeleteWebAuthnCredential(ctx, u, k2.ID, "wrong", "")
	require.NoError(t, err)
	assert.False(t, ok)
	unittest.AssertExistsAndLoadBean(t, &auth_model.WebAuthnCredential{ID: k2.ID})
	ok, err = DeleteWebAuthnCredential(ctx, u, k2.ID, "password", "")
	require.NoError(t, err)
	assert.True(t, ok)
	unittest.AssertNotExistsBean(t, &auth_model.WebAuthnCredential{ID: k2.ID})
	assert.Equal(t, 2, countEvents(t, audit_model.UserWebAuthRemove))

	k3, err := auth_model.CreateCredential(ctx, 4, "k3", &webauthn.Credential{ID: []byte("x4-k3")})
	require.NoError(t, err)
	_, err = DeleteWebAuthnCredential(ctx, u, k3.ID, "password", "")
	assert.ErrorIs(t, err, util.ErrNotExist)
}

func TestParallelDeleteOfLastTwoKeysLeavesOne(t *testing.T) {
	if setting.Database.Type.IsSQLite3() {
		t.Skip("needs row locks: build/slice.ps1 test-db -Pg (A-57)")
	}
	prepareS4(t)
	ctx := t.Context()
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}) // fixture password "password", no authenticator
	k1, err := auth_model.CreateCredential(ctx, u.ID, "p1", &webauthn.Credential{ID: []byte("x8-27-k1")})
	require.NoError(t, err)
	k2, err := auth_model.CreateCredential(ctx, u.ID, "p2", &webauthn.Credential{ID: []byte("x8-27-k2")})
	require.NoError(t, err)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorRequired, Value: registry.TwofactorAll}})

	var wg sync.WaitGroup
	oks := make([]bool, 2)
	errs := make([]error, 2)
	for i, id := range []int64{k1.ID, k2.ID} {
		wg.Go(func() { oks[i], errs[i] = DeleteWebAuthnCredential(ctx, u, id, "password", "") })
	}
	wg.Wait()
	passed, refused := 0, 0
	for i := range 2 {
		if errs[i] == nil && oks[i] {
			passed++
		} else if assert.ErrorIs(t, errs[i], ErrLastFactorRequired) {
			refused++
		}
	}
	assert.Equal(t, 1, passed)
	assert.Equal(t, 1, refused)
	creds, err := auth_model.GetWebAuthnCredentialsByUID(ctx, u.ID)
	require.NoError(t, err)
	assert.Len(t, creds, 1)
}
