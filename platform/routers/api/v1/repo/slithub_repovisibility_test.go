// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-REPO-01-029

import (
	"net/http"
	"testing"

	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCeilingRefusalStatus: generate and migrate answer the ceiling refusal as 422 with the rule text.
func TestCeilingRefusalStatus(t *testing.T) {
	unittest.PrepareTestEnv(t)
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	org.Visibility = structs.VisibleTypePrivate
	require.NoError(t, user_model.UpdateUserCols(t.Context(), org, "visibility"))

	ctx, resp := contexttest.MockAPIContext(t, "user27/template1/generate")
	contexttest.LoadUser(t, ctx, 2)
	contexttest.LoadRepo(t, ctx, 44)
	web.SetForm(ctx, &structs.GenerateRepoOption{Owner: "org3", Name: "w18-open", Topics: true})
	Generate(ctx)
	assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule group_ceiling")

	ctx, resp = contexttest.MockAPIContext(t, "repos/migrate")
	handleMigrateError(ctx, org, util.ErrorWrap(util.ErrUnprocessableContent, "visibility: rule group_ceiling: x"))
	assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule group_ceiling")
}
