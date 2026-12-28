// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-ADMIN-03-005

import (
	"fmt"
	"net/http"
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCreateRepoDefaultPrivate: a missing "private" takes DEFAULT_PRIVATE=private, a sent value wins.
func TestCreateRepoDefaultPrivate(t *testing.T) {
	unittest.PrepareTestEnv(t)
	defer test.MockVariableValue(&setting.Repository.ForcePrivate, false)()
	for i, c := range []struct {
		configured string
		sent       *bool
		want       bool
	}{
		{"private", nil, true},
		{"private", new(false), false},
		{"private", new(true), true},
		{"public", nil, false},
		{"public", new(true), true},
		{"last", nil, false},
		{"last", new(false), false},
	} {
		defer test.MockVariableValue(&setting.Repository.DefaultPrivate, c.configured)()
		name := fmt.Sprintf("w18-default-%d", i)
		ctx, resp := contexttest.MockAPIContext(t, "POST /api/v1/user/repos")
		contexttest.LoadUser(t, ctx, 2)
		CreateUserRepo(ctx, ctx.Doer, api.CreateRepoOption{Name: name, Private: c.sent})
		require.Equal(t, http.StatusCreated, ctx.Resp.WrittenStatus(), resp.Body.String())
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{OwnerID: 2, LowerName: name})
		assert.Equal(t, c.want, repo.IsPrivate, "case %d: DEFAULT_PRIVATE=%s", i, c.configured)
	}

	defer test.MockVariableValue(&setting.Repository.ForcePrivate, true)()
	assert.True(t, privateOrDefault(new(false)))
}
