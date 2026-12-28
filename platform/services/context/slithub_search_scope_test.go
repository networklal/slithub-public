// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package context_test // slithub: BR-SEARCH-01-001

import (
	"net/http"
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
)

// TestSearchScopeOfConcealedOrg (SA-6): the 404 of a private organisation carries no search scope.
func TestSearchScopeOfConcealedOrg(t *testing.T) {
	unittest.PrepareTestEnv(t)
	assign := func(uid int64, opts context.OrgAssignmentOptions) (*context.Context, int) {
		ctx, _ := contexttest.MockContext(t, "GET /org/privated_org/members")
		contexttest.LoadUser(t, ctx, uid)
		ctx.SetPathParam("org", "privated_org")
		context.OrgAssignment(opts)(ctx)
		return ctx, ctx.Resp.WrittenStatus()
	}
	for _, opts := range []context.OrgAssignmentOptions{{}, {RequireMember: true}, {RequireOwner: true}} {
		ctx, status := assign(8, opts)
		assert.Equal(t, http.StatusNotFound, status)
		assert.Nil(t, ctx.Data["SlithubSearchScope"])
	}
	ctx, _ := assign(5, context.OrgAssignmentOptions{})
	assert.Equal(t, "group:23", ctx.Data["SlithubSearchScope"])
}
