// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package share

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"gitea.dev/models/db"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm/contexts"
)

// shareQueries counts the queries of the share table while on.
type shareQueries struct {
	on atomic.Bool
	n  atomic.Int64
}

func (q *shareQueries) BeforeProcess(c *contexts.ContextHook) (context.Context, error) {
	if q.on.Load() && strings.Contains(c.SQL, "slithub_share") {
		q.n.Add(1)
	}
	return c.Ctx, nil
}

func (q *shareQueries) AfterProcess(*contexts.ContextHook) error { return nil }

// X21b findings 18 and 43: one permission check reads the shares once, with and without custom roles.
func TestPermissionCheckReadsSharesOnce(t *testing.T) {
	repo, u := load(t)
	require.NoError(t, db.Insert(t.Context(), &Share{Kind: KindRepo, TargetID: repo.ID, GroupID: 3, MaxRole: "developer"}))
	q := &shareQueries{}
	unittest.GetXORMEngine().AddHook(q)
	t.Cleanup(func() { q.on.Store(false) })
	for _, id := range []int64{4, 8} {
		user := u(id)
		q.n.Store(0)
		q.on.Store(true)
		_, err := slithub_role_model.ResolveRepoRole(t.Context(), repo, user)
		q.on.Store(false)
		require.NoError(t, err)
		assert.EqualValues(t, 1, q.n.Load(), "user %d", id)
	}
}
