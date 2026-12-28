// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"gitea.dev/models/organization"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGroupVisibleHidesPrivateOrg (X-06): the guard answers 404 before the router binds the malformed body (422).
func TestGroupVisibleHidesPrivateOrg(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 23})
	for _, c := range []struct {
		uid     int64
		written bool
	}{{4, true}, {5, false}} {
		ctx, resp := contexttest.MockAPIContext(t, "PATCH /api/v1/orgs/"+org.Name+"/group")
		ctx.Req.Body = io.NopCloser(strings.NewReader(`{"name": 5}`))
		ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: c.uid})
		ctx.Org = &context.APIOrganization{Organization: org}
		GroupVisible(ctx)
		assert.Equal(t, c.written, ctx.Written(), "user %d", c.uid)
		if c.written {
			assert.Equal(t, http.StatusNotFound, resp.Code)
		}
	}
}

// TestLoadParentMissing (X-06): a parent that no longer exists is util.ErrNotExist (404), not a 500.
func TestLoadParentMissing(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx, _ := contexttest.MockAPIContext(t, "PATCH /api/v1/orgs/org3/group")
	_, err := loadParent(ctx, 999999)
	assert.True(t, errors.Is(err, util.ErrNotExist))
}
