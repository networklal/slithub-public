// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergerule // slithub: BR-GOV-02-008

import (
	"context"
	"testing"

	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/auditmeta"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// delegated is a request of member on whose behalf the service account sa acts.
func delegated(t *testing.T, member, sa int64) context.Context {
	ctx := reqctx.NewRequestContextForTest(t)
	auditmeta.SetDelegate(ctx, auditmeta.Delegate{ID: sa, MemberID: member})
	return ctx
}

func TestCanResolveDelegated(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 3})
	require.NoError(t, issue.LoadRepo(ctx))
	protect := &git_model.ProtectedBranch{RepoID: 1, RuleName: "master"}
	require.NoError(t, git_model.UpdateProtectBranch(ctx, issue.Repo, protect, git_model.WhitelistOptions{}))
	require.NoError(t, insertRule(ctx, "here", 4))
	can := func(ctx context.Context) bool {
		ok, err := CanResolve(ctx, issue, user(t, 4))
		require.NoError(t, err)
		return ok
	}
	assert.True(t, can(ctx), "eligible approver")
	assert.False(t, can(delegated(t, 4, 5)))
}
