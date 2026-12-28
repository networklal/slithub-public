// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package admin

import (
	"context"
	"net/http"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitrepo"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/slithub/adminflag"
	"gitea.dev/services/slithub/adminflag/adminflagtest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAdminEditHandlerREST (X17f 4.2): PATCH /admin/users/{username} stores all of an edit or nothing.
func TestAdminEditHandlerREST(t *testing.T) {
	patch := func(t *testing.T, doer, u *user_model.User, form *api.EditUserOption) (status int, body string) {
		ctx, resp := contexttest.MockAPIContext(t, "PATCH /api/v1/admin/users/"+u.Name)
		ctx.Doer, ctx.ContextUser = doer, u
		web.SetForm(ctx, form)
		EditUser(ctx)
		return ctx.Resp.WrittenStatus(), resp.Body.String()
	}
	const address = "new-address@example.com"

	t.Run("the other administrator is demoted meanwhile", func(t *testing.T) {
		adminflagtest.Reset(t)
		r1, r2, s := adminflagtest.Account(t, "regular-one", true), adminflagtest.Account(t, "regular-two", true), adminflagtest.Setup(t)
		adminflagtest.Own(t, r1)
		before := adminflagtest.Read(t, r1.ID)
		var status int
		var body string
		require.NoError(t, adminflagtest.Behind(t, func(ctx context.Context) error { return adminflagtest.Demote(ctx, r2) }, func() error {
			status, body = patch(t, s, r1, &api.EditUserOption{
				Admin: new(false), ProhibitLogin: new(true), FullName: new("Edited"), Email: new(address), Password: util.CryptoRandomString(24),
			})
			return nil
		}))
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Contains(t, body, "can not delete the last admin user")
		adminflagtest.Unchanged(t, r1.ID, before, "a refused edit")
		assert.DirExists(t, gitrepo.UserLocalPath(r1.Name))
		adminflagtest.Events(t, map[string]int64{"user_demote": 1, "user:status:admin": 1})
	})

	t.Run("the acting administrator is demoted meanwhile", func(t *testing.T) {
		adminflagtest.Reset(t)
		doer, _, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "spare", true), adminflagtest.Account(t, "target", false)
		before, committed := adminflagtest.Read(t, u.ID), adminflagtest.Copy(doer)
		var status int
		require.NoError(t, adminflagtest.Behind(t, func(ctx context.Context) error { return adminflagtest.Demote(ctx, committed) }, func() error {
			status, _ = patch(t, doer, u, &api.EditUserOption{Admin: new(true), ProhibitLogin: new(true)})
			return nil
		}))
		assert.Equal(t, http.StatusForbidden, status)
		adminflagtest.Unchanged(t, u.ID, before, "a refused edit")
		adminflagtest.Events(t, map[string]int64{"user_demote": 1, "user:status:admin": 1})
	})

	t.Run("the address", func(t *testing.T) {
		adminflagtest.Reset(t)
		doer, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "target", false)
		before := adminflagtest.Read(t, u.ID)
		status, body := patch(t, doer, adminflagtest.Copy(u), &api.EditUserOption{Email: new(""), FullName: new("Edited"), ProhibitLogin: new(true)})
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Contains(t, body, "email address is invalid")
		adminflagtest.Unchanged(t, u.ID, before, "an edit with an empty address")

		status, body = patch(t, doer, adminflagtest.Copy(u), &api.EditUserOption{FullName: new("Edited")})
		require.Equal(t, http.StatusOK, status, body)
		got := adminflagtest.Reload(t, u.ID)
		assert.Equal(t, "Edited", got.FullName)
		assert.Equal(t, u.Email, got.Email)

		status, body = patch(t, doer, adminflagtest.Copy(u), &api.EditUserOption{Email: new(address), Admin: new(true)})
		require.Equal(t, http.StatusOK, status, body)
		got = adminflagtest.Reload(t, u.ID)
		assert.Equal(t, address, got.Email)
		assert.True(t, got.IsAdmin)
		assert.Equal(t, "Edited", got.FullName)
		adminflagtest.Events(t, map[string]int64{"user_promote": 1, "user:status:admin": 1})
	})

	t.Run("the audit of the block", func(t *testing.T) {
		adminflagtest.Reset(t)
		doer, admin, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "acting-admin", true), adminflagtest.Account(t, "target", false)
		// edit sends the form as doer, whom impersonator acts as when it is set, and returns the events of the block
		edit := func(t *testing.T, impersonator *user_model.User, form *api.EditUserOption) []*audit_model.Event {
			t.Helper()
			ctx, resp := contexttest.MockAPIContext(t, "PATCH /api/v1/admin/users/"+u.Name)
			ctx.Doer, ctx.ContextUser = doer, adminflagtest.Reload(t, u.ID)
			ctx.Data[middleware.ContextDataKeySignedUser] = doer
			if impersonator != nil { // as sudo and a web impersonation set it
				ctx.Data[middleware.ContextDataKeyImpersonator] = impersonator
			}
			web.SetForm(ctx, form)
			EditUser(ctx)
			require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus(), resp.Body.String())
			return adminflagtest.EventsOf(t, adminflag.ActionProhibitLoginSet)
		}
		password := util.CryptoRandomString(24)

		require.Len(t, edit(t, nil, &api.EditUserOption{ProhibitLogin: new(true), Password: password}), 1)
		require.Len(t, edit(t, nil, &api.EditUserOption{ProhibitLogin: new(false)}), 2)
		list := edit(t, nil, &api.EditUserOption{FullName: new("Edited")})
		require.Len(t, list, 2, "a full name decides nothing about the block")
		for _, e := range list {
			assert.Equal(t, doer.ID, e.ActorID)
			assert.Zero(t, e.ImpersonatorID)
			assert.Equal(t, u.ID, e.ScopeID)
		}

		list = edit(t, admin, &api.EditUserOption{ProhibitLogin: new(true)})
		require.Len(t, list, 3)
		assert.Equal(t, doer.ID, list[2].ActorID)
		assert.Equal(t, admin.ID, list[2].ImpersonatorID)
		assert.Equal(t, admin.Name, list[2].ImpersonatorName)

		var all []*audit_model.Event
		require.NoError(t, db.GetEngine(t.Context()).Find(&all))
		require.NotEmpty(t, all)
		for _, e := range all {
			if strings.Contains(e.Message+e.Metadata, password) { // never print the event
				t.Errorf("event %s holds the password", e.Action)
			}
		}
	})
}
