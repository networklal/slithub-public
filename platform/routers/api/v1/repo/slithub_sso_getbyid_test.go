// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-IAM-03-008

import (
	"context"
	"net/http"
	"testing"

	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGetByIDUnreadableIs404UnderSSO: under SSO enforcement a member who cannot read a private repository gets the
// upstream 404 on GET /repositories/{id}; a reader without SSO gets the 403 refusal (contract X16 4.1).
func TestGetByIDUnreadableIs404UnderSSO(t *testing.T) {
	unittest.PrepareTestEnv(t)
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(t.Context(), 3, 1))
	t.Cleanup(func() {
		require.NoError(t, slithub_ssoenforce_model.DeleteEnforcement(context.Background(), 3))
		slithub_ssoenforce_model.ResetCache()
	})
	slithub_ssoenforce_model.ResetCache()

	get := func(uid int64) (int, string) {
		ctx, resp := contexttest.MockAPIContext(t, "repositories/3")
		contexttest.LoadUser(t, ctx, uid)
		ctx.SetPathParam("id", "3")
		GetByID(ctx)
		return resp.Code, resp.Body.String()
	}

	// user 28 is a member of org 3 only through team 12, which has no repositories
	code, body := get(28)
	assert.Equal(t, http.StatusNotFound, code)
	assert.NotContains(t, body, "sso")

	// user 2 reads repository 3 and has no SSO session
	code, body = get(2)
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, body, "rule sso_enforce")
}
