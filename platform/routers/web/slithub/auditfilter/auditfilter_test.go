// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auditfilter

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/unittest"
	"gitea.dev/services/contexttest"
	slithub_auditview "gitea.dev/services/slithub/auditview"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

// TestApplyReversedRange (contract X16c 4.10): a To date before the From date sets the field error, applies neither
// bound and keeps the action filter.
func TestApplyReversedRange(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	action := audit_model.Action(slithub_auditview.Catalogue(slithub_auditview.ViewUser)[0].Type)
	ctx, _ := contexttest.MockContext(t, "/user/settings/audit_logs?since=2026-03-10&until=2026-03-01")
	contexttest.LoadUser(t, ctx, 2)
	opts := &audit_model.EventSearchOptions{ScopeType: audit_model.ScopeUser, ScopeID: 2, Action: action}
	Apply(ctx, opts)
	require.False(t, ctx.Written())
	assert.NotEmpty(t, ctx.Data["SlithubAuditRangeError"])
	f, msg := Filter(ctx)
	require.NotNil(t, f, msg)
	assert.Zero(t, f.Since)
	assert.Zero(t, f.Until)
	assert.Equal(t, string(action), f.Action)
	assert.Equal(t, action, opts.Action, "the action filter stays")

	ctx, _ = contexttest.MockContext(t, "/user/settings/audit_logs?since=2026-03-01&until=2026-03-10")
	contexttest.LoadUser(t, ctx, 2)
	Apply(ctx, &audit_model.EventSearchOptions{ScopeType: audit_model.ScopeUser, ScopeID: 2})
	assert.Nil(t, ctx.Data["SlithubAuditRangeError"])
	f, _ = Filter(ctx)
	require.NotNil(t, f)
	assert.Less(t, f.Since, f.Until)
}
