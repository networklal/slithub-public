// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-REPO-01-029

import (
	"net/http"
	"testing"

	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"

	"github.com/stretchr/testify/assert"
)

// TestMigrateCeilingRefusal: the migration form shows the ceiling refusal instead of answering 500.
func TestMigrateCeilingRefusal(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx, resp := contexttest.MockContext(t, "repo/migrate")
	handleMigrateError(ctx, &user_model.User{ID: 3}, util.ErrorWrap(util.ErrUnprocessableContent, "visibility: rule group_ceiling: x"),
		"MigratePost", "repo/migrate/git", &forms.MigrateRepoForm{})
	assert.Equal(t, http.StatusOK, resp.Code)
	assert.Contains(t, ctx.Flash.ErrorMsg, "rule group_ceiling")
}
