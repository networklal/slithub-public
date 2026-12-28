// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth

import (
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-IAM-02-001, BR-IAM-06-001
func TestMayCreateAccounts(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	required := false
	defer test.MockVariableValue(&adminRequireTwoFactor, func() bool { return required })()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	may := func(doer *user_model.User, scope ...any) bool {
		ctx := reqctx.NewRequestContextForTest(t)
		if len(scope) > 0 {
			ctx.GetData()["ApiTokenScope"] = scope[0]
		}
		return MayCreateAccounts(ctx, doer)
	}

	assert.True(t, may(admin), "no token")
	assert.True(t, may(admin, auth_model.AccessTokenScope("write:admin")))
	assert.True(t, may(admin, auth_model.AccessTokenScope("all")))
	for _, scope := range []any{auth_model.AccessTokenScope("write:repository,write:organization"), auth_model.AccessTokenScope("read:admin"), auth_model.AccessTokenScope("nonsense"), "write:admin"} {
		assert.False(t, may(admin, scope), "%v", scope)
	}
	demoted := *admin
	demoted.IsAdmin = false
	assert.False(t, may(&demoted))
	assert.False(t, may(unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})))
	assert.False(t, may(nil))

	required = true
	assert.False(t, may(admin), "second factor required and missing")
	require.NoError(t, db.Insert(t.Context(), &auth_model.TwoFactor{UID: 1}))
	assert.True(t, may(admin), "second factor required and enrolled")
}
