// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package git

import (
	"testing"

	access_model "gitea.dev/models/perm/access"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
)

// slithub: BR-REPO-05-013 with no function set the three checks answer as the base does.
func TestSlithubHooksNil(t *testing.T) {
	assert.Nil(t, SlithubPushListed)
	assert.Nil(t, SlithubMergeListed)
	assert.Nil(t, SlithubBypassListed)
	u, p := &user_model.User{ID: 4}, access_model.Permission{}
	pb := &ProtectedBranch{CanPush: true, EnableWhitelist: true, WhitelistUserIDs: []int64{4}, EnableMergeWhitelist: true, EnableBypassAllowlist: true}
	assert.True(t, pb.CanUserPush(t.Context(), u, p))
	assert.False(t, IsUserMergeWhitelisted(t.Context(), pb, u.ID, p))
	assert.False(t, CanBypassBranchProtection(t.Context(), pb, u, false))
}
