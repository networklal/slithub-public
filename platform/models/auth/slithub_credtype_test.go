// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth_test // slithub: BR-IAM-05-001

import (
	"strings"
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewAccessTokenPrefix(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	tok := &auth.AccessToken{UID: 2, Name: "s39-personal", Scope: auth.AccessTokenScopeAll}
	require.NoError(t, auth.NewAccessToken(t.Context(), tok))
	assert.True(t, strings.HasPrefix(tok.Token, "slpat_"), tok.TokenLastEight)
	assert.Len(t, tok.Token, len("slpat_")+40)
	assert.Equal(t, tok.Token[len(tok.Token)-8:], tok.TokenLastEight)
	found, err := auth.GetAccessTokenBySHA(t.Context(), tok.Token)
	require.NoError(t, err)
	assert.Equal(t, tok.ID, found.ID)

	sa := &auth.AccessToken{UID: 2, Name: "s39-sa", Scope: auth.AccessTokenScopeAll, Type: "service_account"}
	require.NoError(t, auth.NewAccessToken(t.Context(), sa))
	assert.True(t, strings.HasPrefix(sa.Token, "slsat_"))
}

func TestOldFormatTokenVerifies(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	const old = "0123456789abcdef0123456789abcdef01234567"
	tok := &auth.AccessToken{UID: 2, Name: "s39-old", Scope: auth.AccessTokenScopeAll, TokenSalt: "saltsalt12"}
	tok.TokenHash = auth.HashToken(old, tok.TokenSalt)
	tok.TokenLastEight = old[len(old)-8:]
	require.NoError(t, db.Insert(t.Context(), tok))
	found, err := auth.GetAccessTokenBySHA(t.Context(), old)
	require.NoError(t, err)
	assert.Equal(t, tok.ID, found.ID)
}

func TestRegenerateKeepsType(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	tok := &auth.AccessToken{UID: 2, Name: "s39-regen", Scope: auth.AccessTokenScopeAll, Type: "project"}
	require.NoError(t, auth.NewAccessToken(t.Context(), tok))
	re, err := auth.RegenerateAccessToken(t.Context(), tok.ID, 2, "project")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(re.Token, "slprt_"))
	assert.NotEqual(t, tok.Token, re.Token)
	found, err := auth.GetAccessTokenBySHA(t.Context(), re.Token)
	require.NoError(t, err)
	assert.Equal(t, tok.ID, found.ID)
}
