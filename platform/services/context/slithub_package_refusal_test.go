// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package context // slithub: BR-ORG-04-018

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	slithub_deploytoken_model "gitea.dev/models/slithub/deploytoken"
	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPackageRefusalConcealsPrivateOrg (contract S47 4.12): a package request refused by the address list names a
// private owner only to a doer and credential that may read it. The requests carry no address, so they are outside.
func TestPackageRefusalConcealsPrivateOrg(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_ipallow_model.Insert(t.Context(), &slithub_ipallow_model.Entry{OwnerID: 23, CIDR: "192.0.2.0/24", CreatedBy: 1}))
	slithub_ipallow.ResetCache()
	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Where("owner_id = ?", 23).Delete(new(slithub_ipallow_model.Entry))
		slithub_ipallow.ResetCache()
	})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 23})
	load := func(id int64) *user_model.User { return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}) }
	unknown := user_model.ErrUserRedirectNotExist{Name: "privated_org"}.Error()

	type answer struct {
		status int
		msg    string
		pkg    *Package
	}
	run := func(doer *user_model.User, scope auth_model.AccessTokenScope, cancelled bool) answer {
		reqCtx := reqctx.NewRequestContextForTest(t)
		var parent context.Context = reqCtx
		if cancelled {
			c, cancel := context.WithCancel(reqCtx)
			cancel()
			parent = c
		}
		req := httptest.NewRequest(http.MethodGet, "/api/packages/privated_org", nil).WithContext(parent)
		base := NewBaseContext(httptest.NewRecorder(), req)
		chiCtx := chi.NewRouteContext()
		chiCtx.URLParams.Add("username", "privated_org")
		base.SetContextValue(chi.RouteCtxKey, chiCtx)
		if scope != "" {
			base.Data["ApiTokenScope"] = scope
		}
		var a answer
		a.pkg = packageAssignment(&packageAssignmentCtx{Base: base, Doer: doer, ContextUser: owner}, func(status int, msg string) {
			a.status, a.msg = status, msg
		})
		return a
	}
	concealed := func(a answer, msg string) {
		assert.Equal(t, http.StatusNotFound, a.status, msg)
		assert.Equal(t, unknown, a.msg, msg)
	}

	concealed(run(load(8), "", false), "no read on the owner")
	concealed(run(load(5), auth_model.AccessTokenScope("public-only,read:package"), false), "a member with a public-only token")
	concealed(run(load(5), "", true), "a failing disclosure lookup")
	a := run(load(5), auth_model.AccessTokenScope("read:package"), false)
	assert.Equal(t, http.StatusForbidden, a.status, "the same member with an unrestricted token")
	assert.Contains(t, a.msg, "privated_org")

	token := func(orgID int64, name string) *user_model.User {
		key, err := slithub_deploytoken_model.NewGroupToken(t.Context(), orgID, name, perm.AccessModeNone, &slithub_deploytoken_model.Side{Scopes: "read_package_registry"})
		require.NoError(t, err)
		return user_model.NewDeployKeyUserWithKeyID(key.ID)
	}
	a = run(token(23, "in-reach"), "", false)
	assert.Equal(t, http.StatusForbidden, a.status, "an in-reach deploy token")
	a = run(token(3, "outside"), "", false)
	assert.Zero(t, a.status, "outside its reach nothing is written here")
	require.NotNil(t, a.pkg)
	assert.Equal(t, perm.AccessModeNone, a.pkg.AccessMode, "the route guard answers 401")
}
