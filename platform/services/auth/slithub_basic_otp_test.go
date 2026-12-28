// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth // slithub: BR-IAM-01-033

import (
	"net/http"
	"net/http/httptest"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestBasicAuthOTPFailureCounts: a wrong X-Gitea-OTP over basic auth keeps the sign-in token and notes an address
// failure (X8-10, BR-IAM-01-033, BR-PLANS-06-008).
func TestBasicAuthOTPFailureCounts(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Service.EnableBasicAuth, true))
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	has, err := auth_model.HasWebAuthnRegistrationsByUID(ctx, 24)
	require.NoError(t, err)
	require.False(t, has, "user24 has no security key")
	// a TOTP encrypted with the test SECRET_KEY replaces the fixture row (its secret does not decrypt here)
	old, err := auth_model.GetTwoFactorByUID(ctx, 24)
	require.NoError(t, err)
	require.NoError(t, auth_model.DeleteTwoFactorByID(ctx, old.ID, 24))
	tf := &auth_model.TwoFactor{UID: 24}
	require.NoError(t, tf.SetSecret("JBSWY3DPEHPK3PXP"))
	require.NoError(t, auth_model.NewTwoFactor(ctx, tf))

	verify := func(addr string) error {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/user", nil)
		req.RemoteAddr = addr + ":1234"
		req.SetBasicAuth("user24", "password")
		req.Header.Set("X-Gitea-OTP", "000000")
		u, err := (&Basic{}).Verify(req, httptest.NewRecorder(), reqctx.ContextData{}, nil)
		assert.Nil(t, u)
		return err
	}
	refusal := func(err error) *slithub_ratelimit.RefusedError {
		var re *slithub_ratelimit.RefusedError
		require.ErrorAs(t, err, &re)
		return re
	}

	// (a) the token taken by the failed OTP is kept
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitSignInBurst, Value: int64(2)}})
	require.ErrorIs(t, verify("192.0.2.101"), util.ErrInvalidArgument, "invalid provided OTP")
	require.NoError(t, slithub_ratelimit.CheckBasicSignIn(ctx, "192.0.2.101:1234", "user24"))
	assert.Equal(t, slithub_ratelimit.Surface("signin"), refusal(slithub_ratelimit.CheckBasicSignIn(ctx, "192.0.2.101:1234", "user24")).Surface)

	// (b) each failed OTP is an address failure
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitAuthFailureLimit, Value: int64(1)}})
	_ = verify("192.0.2.102")
	_ = verify("192.0.2.102")
	re := refusal(slithub_ratelimit.CheckBasicSignIn(ctx, "192.0.2.102:1234", "user24"))
	assert.Equal(t, slithub_ratelimit.Surface("auth_failure"), re.Surface)
	assert.Equal(t, http.StatusForbidden, re.Status)
}
