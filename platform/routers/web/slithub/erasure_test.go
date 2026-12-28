// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"strconv"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/contexttest"
	slithub_erasure "gitea.dev/services/slithub/erasure"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestErasureRefusalText(t *testing.T) {
	ctx, _ := contexttest.MockContext(t, "POST /-/admin/erasures")
	assert.Contains(t, ErasureRefusalText(ctx, &slithub_erasure.Refusal{Status: http.StatusConflict, Rule: "erasure.last_admin", Text: "x"}), "slithub.erasure.refused")
	assert.Contains(t, ErasureRefusalText(ctx, &slithub_erasure.Refusal{Status: http.StatusNotFound, Text: "x"}), "slithub.erasure.not_found")
	assert.Equal(t, "plain", ErasureRefusalText(ctx, errors.New("plain")))
}

func TestErasureFormResolvesLoginFirst(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	target := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	digits := strconv.FormatInt(target.ID, 10)
	named := &user_model.User{Name: digits, LowerName: digits, Email: "x4-digits@example.com", Type: user_model.UserTypeIndividual}
	require.NoError(t, db.Insert(t.Context(), named))

	ctx, _ := contexttest.MockContext(t, "POST /-/admin/erasures")
	id, ok := erasureSubject(ctx, digits)
	require.True(t, ok)
	assert.Equal(t, named.ID, id, "a value is a login first")
	id, ok = erasureSubject(ctx, "#"+digits)
	require.True(t, ok)
	assert.Equal(t, target.ID, id, "#<id> is a user ID")
	_, ok = erasureSubject(ctx, "#x")
	assert.False(t, ok)
	_, ok = erasureSubject(ctx, "#999999")
	assert.False(t, ok)
	_, ok = erasureSubject(ctx, "no-such-login")
	assert.False(t, ok)
}
