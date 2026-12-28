// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package org // slithub: BR-ADMIN-03-005

import (
	"net/http"
	"testing"

	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCreateOrgDefaultVisibility: a missing "visibility" takes DEFAULT_ORG_VISIBILITY, a sent value wins.
func TestCreateOrgDefaultVisibility(t *testing.T) {
	unittest.PrepareTestEnv(t)
	defer test.MockVariableValue(&setting.Service.DefaultOrgVisibilityMode, api.VisibleTypeLimited)()
	for name, c := range map[string]struct {
		sent api.VisibilityString
		want api.VisibleType
	}{
		"w18-org-missing": {"", api.VisibleTypeLimited},
		"w18-org-public":  {api.VisibilityStringPublic, api.VisibleTypePublic},
		"w18-org-private": {api.VisibilityStringPrivate, api.VisibleTypePrivate},
	} {
		ctx, resp := contexttest.MockAPIContext(t, "POST /api/v1/orgs")
		contexttest.LoadUser(t, ctx, 2)
		web.SetForm(ctx, &api.CreateOrgOption{UserName: name, Visibility: c.sent})
		Create(ctx)
		require.Equal(t, http.StatusCreated, ctx.Resp.WrittenStatus(), resp.Body.String())
		assert.Equal(t, c.want, unittest.AssertExistsAndLoadBean(t, &user_model.User{LowerName: name}).Visibility, name)
	}
}
