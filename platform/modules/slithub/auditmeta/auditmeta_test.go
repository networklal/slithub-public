// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auditmeta

import (
	"context"
	"strings"
	"testing"

	"gitea.dev/modules/json"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/web/middleware"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDelegationMetadata(t *testing.T) {
	ctx := reqctx.NewRequestContextForTest(t)
	data := middleware.GetContextData(ctx)
	data[DataKeyDelegate] = Delegate{ID: 7, Name: "sa", MemberID: 3, MemberName: strings.Repeat("m", 300)}

	md := Delegation(ctx, 3, map[string]any{"x": 1})
	assert.Equal(t, map[string]any{"type": "user", "id": int64(7), "name": "sa"}, OnBehalfOf(md))
	assert.Equal(t, "delegated", AuthorClass(md))
	assert.Len(t, md["attribution"], AttributionMax)
	assert.Equal(t, 1, md["x"])

	other := Delegation(ctx, 9, map[string]any{"x": 1}) // not the signed member
	assert.Nil(t, OnBehalfOf(other))
	assert.Equal(t, "", AuthorClass(nil))
}

// TestPushEnvEmptyWithoutDelegate: X15-05 a push of a request without a Delegate keeps its environment; with one
// it carries exactly one GITEA_SLITHUB_DELEGATE entry.
func TestPushEnvEmptyWithoutDelegate(t *testing.T) {
	assert.Nil(t, PushEnv(context.Background()))
	ctx := reqctx.NewRequestContextForTest(t)
	assert.Nil(t, PushEnv(ctx))

	d := Delegate{ID: 7, Name: "sa", MemberID: 3, MemberName: "m", OrgID: 5}
	SetDelegate(ctx, d)
	got, ok := DelegateOf(ctx)
	require.True(t, ok)
	assert.Equal(t, d, got)
	env := PushEnv(ctx)
	require.Len(t, env, 1)
	v, found := strings.CutPrefix(env[0], EnvDelegate+"=")
	require.True(t, found)
	var back Delegate
	require.NoError(t, json.Unmarshal([]byte(v), &back))
	assert.Equal(t, d, back)
	SetDelegate(context.Background(), d) // no request data: nothing happens
}
