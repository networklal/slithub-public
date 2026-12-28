// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"testing"

	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRootOnly: a RootOnly key is writable at the top-level group only, for site administrators too (BR-CR-09-001).
func TestRootOnly(t *testing.T) {
	prepare(t)
	grouptree.Replace([]grouptree.Node{{OrgID: 17, ParentID: 3, Segment: "s", Depth: 2}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	admin := user(t, 1)
	key := registry.KeyMergePipelineRequired
	sub := registry.Scope{Kind: registry.ScopeOrg, ID: 17, OrgID: 17, Groups: []int64{3}}
	for _, err := range []error{
		SetManyAs(t.Context(), admin, sub, map[string]any{key: true}, nil),
		UnsetMany(t.Context(), admin, sub, []string{key}),
		func() error { _, err := authorize(t.Context(), admin, sub, key, opLock); return err }(),
	} {
		require.ErrorIs(t, err, util.ErrUnprocessableContent)
		assert.Equal(t, key+": rule root_only: set on the top-level group only", err.Error())
	}
	require.NoError(t, SetManyAs(t.Context(), admin, registry.Scope{Kind: registry.ScopeOrg, ID: 3, OrgID: 3}, map[string]any{key: true}, nil))
}
