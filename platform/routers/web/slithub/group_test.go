// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRefusePersonalNamespace(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	run := func(org string, doer int64) (int, string, bool) {
		ctx, resp := contexttest.MockContext(t, "org/"+org+"/subgroups/new")
		contexttest.LoadUser(t, ctx, doer)
		ctx.SetPathParam("org", org)
		RefusePersonalNamespace(ctx)
		return resp.Code, resp.Body.String(), ctx.Written()
	}
	code, body, written := run("user2", 4)
	assert.True(t, written)
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Contains(t, body, "slithub.groups.err_personal_namespace") // MockLocale answers the key

	_, _, written = run("org3", 4)
	assert.False(t, written)
	_, _, written = run("no-such-user", 4)
	assert.False(t, written)

	code, _, written = run("user31", 4) // private, shares no org with user4
	assert.True(t, written)
	assert.Equal(t, http.StatusNotFound, code)
}

func TestRefuseVisibility(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	org := &user_model.User{Name: "s7rv", LowerName: "s7rv", Type: user_model.UserTypeOrganization}
	require.NoError(t, db.Insert(t.Context(), org))
	_, err := db.GetEngine(t.Context()).Table("repository").Insert(map[string]any{"owner_id": org.ID, "owner_name": org.Name, "name": "pubrepo", "lower_name": "pubrepo", "is_private": false})
	require.NoError(t, err)

	ctx, resp := contexttest.MockContext(t, "org/s7rv/settings/visibility")
	ctx.Org = &context.Organization{Organization: (*organization.Organization)(org)}
	assert.True(t, RefuseVisibility(ctx, structs.VisibleTypePrivate))
	assert.True(t, strings.Contains(resp.Body.String(), "pubrepo"), resp.Body.String())

	ctx, _ = contexttest.MockContext(t, "org/s7rv/settings/visibility")
	ctx.Org = &context.Organization{Organization: (*organization.Organization)(org)}
	assert.False(t, RefuseVisibility(ctx, structs.VisibleTypeLimited))
}

func TestRefuseRateLimited(t *testing.T) {
	ctx, resp := contexttest.MockContext(t, "POST /org/o/subgroups/new")
	assert.True(t, refuse(ctx, &slithub_ratelimit.RefusedError{Surface: "group_create", RetryAfter: time.Minute}))
	assert.Equal(t, http.StatusTooManyRequests, resp.Code)
	assert.Equal(t, "60", resp.Header().Get("Retry-After"))
	assert.Contains(t, resp.Body.String(), "rule ratelimit.group_create")
}
