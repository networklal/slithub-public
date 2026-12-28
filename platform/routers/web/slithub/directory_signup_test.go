// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"testing"

	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
)

func TestActivationRedirect(t *testing.T) {
	t.Run("BR-IAM-02-027 #4 an anonymous e-mail-confirmation sign-up is redirected to the sign-in page with the confirmation text", func(t *testing.T) {
		ctx, resp := contexttest.MockContext(t, "POST /user/sign_up")
		assert.True(t, ActivationRedirect(ctx, "check your mail"))
		assert.Equal(t, http.StatusSeeOther, resp.Code)
		assert.Equal(t, "/user/login", resp.Header().Get("Location"))
		assert.Equal(t, "check your mail", ctx.Flash.InfoMsg)

		ctx, resp = contexttest.MockContext(t, "POST /user/sign_up")
		ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
		assert.False(t, ActivationRedirect(ctx, "check your mail"))
		assert.False(t, ctx.Written())
		assert.Empty(t, ctx.Flash.InfoMsg)
	})
}
