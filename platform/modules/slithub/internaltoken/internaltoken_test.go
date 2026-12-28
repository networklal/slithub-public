// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package internaltoken

import (
	"testing"
	"time"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mint(t *testing.T, method jwt.SigningMethod, key any, iat, exp *time.Time) string {
	t.Helper()
	c := jwt.RegisteredClaims{}
	if iat != nil {
		c.IssuedAt = jwt.NewNumericDate(*iat)
	}
	if exp != nil {
		c.ExpiresAt = jwt.NewNumericDate(*exp)
	}
	s, err := jwt.NewWithClaims(method, c).SignedString(key)
	require.NoError(t, err)
	return s
}

func TestVerify(t *testing.T) {
	const secret = "test-internal-secret"
	defer test.MockVariableValue(&setting.InternalToken, secret)()
	key := []byte(secret)
	now := time.Now().Truncate(time.Second)
	at := func(d time.Duration) *time.Time { v := now.Add(d); return &v }

	fresh, err := Sign(now)
	require.NoError(t, err)
	assert.NoError(t, Verify(fresh, now))

	// exp 1 s past is inside the leeway, 31 s past is refused
	assert.NoError(t, Verify(mint(t, jwt.SigningMethodHS256, key, at(-61*time.Second), at(-1*time.Second)), now))
	assert.Error(t, Verify(mint(t, jwt.SigningMethodHS256, key, at(-61*time.Second), at(-31*time.Second)), now))

	// lifetime 300 s valid, 301 s refused
	assert.NoError(t, Verify(mint(t, jwt.SigningMethodHS256, key, at(0), at(300*time.Second)), now))
	assert.Error(t, Verify(mint(t, jwt.SigningMethodHS256, key, at(0), at(301*time.Second)), now))

	// a token that expires at or before its issue time is refused (M1)
	assert.Error(t, Verify(mint(t, jwt.SigningMethodHS256, key, at(0), at(0)), now), "exp == iat")
	assert.Error(t, Verify(mint(t, jwt.SigningMethodHS256, key, at(0), at(-10*time.Second)), now), "exp < iat")

	bad := map[string]string{
		"no exp":        mint(t, jwt.SigningMethodHS256, key, at(0), nil),
		"no iat":        mint(t, jwt.SigningMethodHS256, key, nil, at(300*time.Second)),
		"wrong key":     mint(t, jwt.SigningMethodHS256, []byte("other"), at(0), at(300*time.Second)),
		"HS512":         mint(t, jwt.SigningMethodHS512, key, at(0), at(300*time.Second)),
		"none":          mint(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, at(0), at(300*time.Second)),
		"raw secret":    secret,
		"empty":         "",
		"garbage":       "a.b.c",
		"iat in future": mint(t, jwt.SigningMethodHS256, key, at(120*time.Second), at(300*time.Second)),
	}
	for name, tok := range bad {
		err := Verify(tok, now)
		require.Error(t, err, name)
		if tok != "" {
			assert.NotContains(t, err.Error(), tok, name)
		}
	}

	// Sign sets the lifetime to MaxLifetime
	claims := &jwt.RegisteredClaims{}
	_, _, err = jwt.NewParser().ParseUnverified(fresh, claims)
	require.NoError(t, err)
	assert.Equal(t, MaxLifetime, claims.ExpiresAt.Sub(claims.IssuedAt.Time))

	// an empty secret makes Sign fail and Verify refuse
	defer test.MockVariableValue(&setting.InternalToken, "")()
	_, err = Sign(now)
	assert.Error(t, err)
	assert.Error(t, Verify(fresh, now))
}
