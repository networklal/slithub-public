// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"context"
	"errors"
	"testing"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOnChangeRollsBack(t *testing.T) {
	prepare(t)
	key := registry.KeyAuditVerifyPageSize
	t.Cleanup(func() { delete(onChange, key) })
	var seen []any
	OnChange(key, func(_ context.Context, _ *user_model.User, before, after any) error {
		seen = append(seen, before, after)
		return errors.New("refused")
	})
	_, err := Set(t.Context(), user(t, 1), ScopeInstance(), key, float64(50))
	require.Error(t, err)
	assert.Equal(t, []any{nil, int64(50)}, seen)
	assert.Zero(t, rows(t))
	assert.Empty(t, events(t, ActionSet))
}
