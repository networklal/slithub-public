// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package scim

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUsername(t *testing.T) {
	assert.Equal(t, "John-Doe", normalize("--John  Doe!!"))
	assert.Equal(t, "a-b-c", normalize("a.b_c"))
	assert.Equal(t, "jo-se", normalize("joése"))
	assert.Empty(t, normalize("..."))
	assert.Equal(t, "abc-1", fit("abcdef", "-1", 5))

	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	t.Cleanup(func() { registry.Replace(nil) })
	_, err := Username(ctx, strings.Repeat("a", 400))
	var se *Error
	require.True(t, errors.As(err, &se))
	assert.Equal(t, http.StatusBadRequest, se.Status)
	assert.Contains(t, se.Detail, "rule max_length")

	name, err := Username(ctx, "user2") // the fixture user2 exists
	require.NoError(t, err)
	assert.Equal(t, "user2-1", name)

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySCIMSuffixTries, Value: int64(0)}})
	name, err = Username(ctx, "user2")
	require.NoError(t, err)
	assert.Regexp(t, `^user2-[a-z0-9]{6}$`, name)
}
