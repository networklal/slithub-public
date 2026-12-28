// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auditmeta_test // slithub: BR-GOV-02-008

import (
	"context"
	"testing"

	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/auditmeta"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCarryDelegate(t *testing.T) {
	d := auditmeta.Delegate{ID: 5, MemberID: 4}
	from := reqctx.NewRequestContextForTest(t)
	auditmeta.SetDelegate(from, d)
	ctx := auditmeta.CarryDelegate(context.Background(), from)
	got, ok := auditmeta.DelegateOf(ctx)
	require.True(t, ok)
	assert.Equal(t, d, got)
	assert.Len(t, auditmeta.PushEnv(ctx), 1)
	_, ok = auditmeta.DelegateOf(auditmeta.CarryDelegate(context.Background(), context.Background()))
	assert.False(t, ok)
	other := reqctx.NewRequestContextForTest(t)
	auditmeta.SetDelegate(other, auditmeta.Delegate{ID: 6, MemberID: 4})
	got, _ = auditmeta.DelegateOf(auditmeta.CarryDelegate(other, from))
	assert.EqualValues(t, 6, got.ID, "request data wins over the carried value")
}
