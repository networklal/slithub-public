// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package branchrule // slithub: BR-GOV-02-008

import (
	"context"
	"testing"

	git_model "gitea.dev/models/git"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/auditmeta"
	"github.com/stretchr/testify/assert"
)

// delegated is a request of member on whose behalf the service account sa acts.
func delegated(t *testing.T, member, sa int64) context.Context {
	ctx := reqctx.NewRequestContextForTest(t)
	auditmeta.SetDelegate(ctx, auditmeta.Delegate{ID: sa, MemberID: member})
	return ctx
}

func TestMayBypassPushDelegated(t *testing.T) {
	repo, _ := prepare(t)
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	may := func(ctx context.Context, listed ...int64) bool {
		return MayBypassPush(ctx, &git_model.ProtectedBranch{RepoID: repo.ID, EnableBypassAllowlist: true, BypassAllowlistUserIDs: listed}, member)
	}
	assert.False(t, may(delegated(t, 4, 5), 4))
	assert.True(t, may(delegated(t, 4, 5), 4, 5))
	assert.True(t, may(t.Context(), 4))
}
