// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package secretbypass

import (
	"context"
	"strings"
	"testing"

	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/web/middleware"

	"github.com/stretchr/testify/assert"
)

func TestValid(t *testing.T) {
	assert.False(t, Valid(""))
	assert.False(t, Valid("   "))
	assert.True(t, Valid(strings.Repeat("a", 255)))
	assert.False(t, Valid(strings.Repeat("a", 256)))
	assert.False(t, Valid("a\x07b"))
	assert.False(t, Valid("a\nb"))
	assert.False(t, Valid("a\x7fb"))
	assert.True(t, Valid(strings.Repeat("é", 255)))
	assert.False(t, Valid(strings.Repeat("é", 256)))
	assert.True(t, Valid("  needed  "))
}

func TestSetAndPushOptions(t *testing.T) {
	// no request data: nothing stored, nothing to push
	assert.True(t, Set(context.Background(), "needed"))
	assert.Nil(t, PushOptions(context.Background()))

	ctx := reqctx.NewRequestContextForTest(t)
	assert.Nil(t, PushOptions(ctx))
	assert.True(t, Set(ctx, ""))
	assert.Nil(t, PushOptions(ctx))
	assert.False(t, Set(ctx, "bad\x07"))
	assert.Nil(t, PushOptions(ctx))
	assert.Nil(t, middleware.GetContextData(ctx)[DataKey])
	assert.True(t, Set(ctx, "  needed  "))
	assert.Equal(t, []string{"secret-bypass-reason=needed"}, PushOptions(ctx))
}
