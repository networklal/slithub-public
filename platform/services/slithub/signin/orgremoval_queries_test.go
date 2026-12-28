// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"context"
	"sync/atomic"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm/contexts"
)

// sweepQueries counts the queries while on.
type sweepQueries struct {
	on atomic.Bool
	n  atomic.Int64
}

func (q *sweepQueries) BeforeProcess(c *contexts.ContextHook) (context.Context, error) {
	if q.on.Load() {
		q.n.Add(1)
	}
	return c.Ctx, nil
}

func (q *sweepQueries) AfterProcess(*contexts.ContextHook) error { return nil }

// X21b finding 41: an organisation whose members all have a second factor costs the sweep one query.
func TestRemovalCandidatesOneQueryWhenAllEnrolled(t *testing.T) {
	prepareOrgTwoFactor(t)
	ctx := t.Context()
	org := organization.OrgFromUser(load(t, 3))
	for _, id := range []int64{2, 4} {
		require.NoError(t, db.Insert(ctx, &auth_model.TwoFactor{UID: id}))
	}
	require.NoError(t, db.Insert(ctx, &auth_model.WebAuthnCredential{UserID: 28, Name: "k", LowerName: "k", CredentialID: []byte("x21b")}))
	q := &sweepQueries{}
	unittest.GetXORMEngine().AddHook(q)
	t.Cleanup(func() { q.on.Store(false) })
	q.on.Store(true)
	members, err := RemovalCandidates(ctx, org)
	q.on.Store(false)
	require.NoError(t, err)
	assert.Empty(t, members)
	assert.EqualValues(t, 1, q.n.Load())
}
