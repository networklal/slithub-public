// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package admin

import (
	gocontext "context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	erasure_model "gitea.dev/models/slithub/erasure"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"
	"gitea.dev/services/slithub/adminflag"
	"gitea.dev/services/slithub/adminflag/adminflagtest"
	slithub_erasure "gitea.dev/services/slithub/erasure"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAdminEditHandlerWeb (X17f 4.2, 4.6): the edit page stores all of an edit or nothing, an untouched box decides
// nothing about the sign-in block, and a failed rename does not hide what was stored.
func TestAdminEditHandlerWeb(t *testing.T) {
	const marker = "slithub_prohibit_login_was"
	// get opens the edit page and returns the form as a browser would send it back, and the value of the marker
	get := func(t *testing.T, doer *user_model.User, id int64) (*forms.AdminEditUserForm, string) {
		t.Helper()
		ctx, resp := contexttest.MockContext(t, "GET /-/admin/users/"+strconv.FormatInt(id, 10)+"/edit")
		ctx.Doer = doer
		ctx.SetPathParam("userid", strconv.FormatInt(id, 10))
		EditUser(ctx)
		require.Equal(t, http.StatusOK, resp.Code)
		u := ctx.Data["User"].(*user_model.User)
		return &forms.AdminEditUserForm{
			LoginType: "0-0", UserName: u.Name, LoginName: u.LoginName, FullName: u.FullName, Email: u.Email, Website: u.Website,
			Location: u.Location, Language: u.Language, MaxRepoCreation: u.MaxRepoCreation, Active: u.IsActive, Admin: u.IsAdmin,
			Restricted: u.IsRestricted, AllowGitHook: u.AllowGitHook, AllowImportLocal: u.AllowImportLocal,
			AllowCreateOrganization: u.AllowCreateOrganization, ProhibitLogin: u.ProhibitLogin, Visibility: u.Visibility,
		}, strconv.FormatBool(u.ProhibitLogin)
	}
	// post sends the form; values holds what the handler reads beside it
	post := func(t *testing.T, doer *user_model.User, id int64, form *forms.AdminEditUserForm, values url.Values) (*context.Context, string) {
		ctx, resp := contexttest.MockContext(t, "POST /-/admin/users/"+strconv.FormatInt(id, 10)+"/edit")
		ctx.Doer = doer
		ctx.Data[middleware.ContextDataKeySignedUser] = doer
		ctx.SetPathParam("userid", strconv.FormatInt(id, 10))
		contexttest.MockRequestPostForm(ctx.Req, values)
		web.SetForm(ctx, form)
		EditUserPost(ctx)
		return ctx, test.RedirectURL(resp)
	}
	stored := func(t *testing.T, ctx *context.Context) {
		t.Helper()
		require.Empty(t, ctx.Flash.ErrorMsg)
		require.NotEmpty(t, ctx.Flash.SuccessMsg)
	}

	t.Run("the page sends the rendered block", func(t *testing.T) {
		b, err := os.ReadFile(filepath.Join(setting.StaticRootPath, "templates", "admin", "user", "edit.tmpl"))
		require.NoError(t, err)
		assert.Contains(t, string(b), `<input type="hidden" name="`+marker+`" value="{{.User.ProhibitLogin}}">`)
	})

	t.Run("the other administrator is demoted meanwhile", func(t *testing.T) {
		adminflagtest.Reset(t)
		r1, r2, s := adminflagtest.Account(t, "regular-one", true), adminflagtest.Account(t, "regular-two", true), adminflagtest.Setup(t)
		adminflagtest.Own(t, r1)
		before := adminflagtest.Read(t, r1.ID)
		form, was := get(t, s, r1.ID)
		form.Admin, form.ProhibitLogin, form.FullName, form.UserName, form.Email = false, true, "Edited", "renamed", "new-address@example.com"
		var ctx *context.Context
		require.NoError(t, adminflagtest.Behind(t, func(ctx gocontext.Context) error { return adminflagtest.Demote(ctx, r2) }, func() error {
			ctx, _ = post(t, s, r1.ID, form, url.Values{marker: {was}})
			return nil
		}))
		assert.Contains(t, ctx.Flash.ErrorMsg, "auth.last_admin")
		assert.Empty(t, ctx.Flash.SuccessMsg)
		adminflagtest.Unchanged(t, r1.ID, before, "a refused edit")
		assert.DirExists(t, gitrepo.UserLocalPath(r1.Name))
		assert.NoDirExists(t, gitrepo.UserLocalPath("renamed"))
		_, err := user_model.GetUserByName(t.Context(), "renamed")
		assert.True(t, user_model.IsErrUserNotExist(err), "%v", err)
		adminflagtest.Events(t, map[string]int64{"user_demote": 1, "user:status:admin": 1})
	})

	t.Run("an untouched unchecked box after an admission", func(t *testing.T) {
		adminflagtest.Reset(t)
		doer, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "target", false)
		form, was := get(t, doer, u.ID)
		require.Equal(t, "false", was)
		_, err := slithub_erasure.Submit(t.Context(), doer, slithub_erasure.SubmitOptions{Kind: erasure_model.KindDelete, UserID: u.ID})
		require.NoError(t, err)
		requests := adminflagtest.Requests(t, u.ID)
		form.FullName = "Edited"
		ctx, _ := post(t, doer, u.ID, form, url.Values{marker: {was}})
		stored(t, ctx)
		got := adminflagtest.Reload(t, u.ID)
		assert.Equal(t, "Edited", got.FullName)
		assert.True(t, got.ProhibitLogin)
		require.Len(t, requests, 1)
		assert.Equal(t, erasure_model.HoldHeld, requests[0].LoginHold)
		assert.Equal(t, requests, adminflagtest.Requests(t, u.ID))
	})

	t.Run("an untouched checked box after the block ended", func(t *testing.T) {
		adminflagtest.Reset(t)
		doer, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "target", false)
		block := func(blocked bool) {
			require.NoError(t, user_service.UpdateAuth(t.Context(), adminflagtest.Reload(t, u.ID), &user_service.UpdateAuthOptions{ProhibitLogin: optional.Some(blocked)}))
		}
		block(true)
		form, was := get(t, doer, u.ID)
		require.Equal(t, "true", was)
		block(false)
		form.FullName = "Edited"
		ctx, _ := post(t, doer, u.ID, form, url.Values{marker: {was}})
		stored(t, ctx)
		got := adminflagtest.Reload(t, u.ID)
		assert.Equal(t, "Edited", got.FullName)
		assert.False(t, got.ProhibitLogin)
	})

	for name, values := range map[string]url.Values{"missing": {}, "invalid": {marker: {"maybe"}}} {
		for _, box := range []bool{false, true} {
			t.Run("a marker that is "+name+", box "+strconv.FormatBool(box), func(t *testing.T) {
				adminflagtest.Reset(t)
				r1, r2, plain := adminflagtest.Account(t, "regular-one", true), adminflagtest.Account(t, "regular-two", true), adminflagtest.Account(t, "plain", false)
				adminflagtest.Setup(t)
				// a build before X17f left r2 blocked by a cancelled request, and a later request took the block over
				adminflagtest.SetCols(t, r2.ID, &user_model.User{ProhibitLogin: true}, "prohibit_login")
				for _, r := range []*erasure_model.Request{
					{State: erasure_model.StateCancelled, LoginHold: erasure_model.HoldUnknown},
					{State: erasure_model.StateFailed, LoginHold: erasure_model.HoldHeld},
				} {
					r.Kind, r.SubjectType, r.UserID = erasure_model.KindDelete, erasure_model.SubjectUser, r2.ID
					require.NoError(t, erasure_model.Insert(t.Context(), r))
				}
				requests := adminflagtest.Requests(t, r2.ID)
				for _, u := range []*user_model.User{r2, plain} {
					form, _ := get(t, r1, u.ID)
					form.ProhibitLogin, form.FullName = box, "Edited"
					ctx, _ := post(t, r1, u.ID, form, values)
					stored(t, ctx)
					got := adminflagtest.Reload(t, u.ID)
					assert.Equal(t, "Edited", got.FullName)
					assert.Equal(t, u.ID == r2.ID, got.ProhibitLogin, u.Name)
				}
				assert.Equal(t, requests, adminflagtest.Requests(t, r2.ID))
				adminflagtest.Refused(t, adminflag.RefuseLastAdmin(t.Context(), r1), r1.ID, "the blocked administrator does not count")
				adminflagtest.Events(t, nil)
			})
		}
	}

	t.Run("a changed box", func(t *testing.T) {
		adminflagtest.Reset(t)
		doer, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "target", false)
		for _, blocked := range []bool{true, false} {
			form, was := get(t, doer, u.ID)
			form.ProhibitLogin = blocked
			ctx, _ := post(t, doer, u.ID, form, url.Values{marker: {was}})
			stored(t, ctx)
			assert.Equal(t, blocked, adminflagtest.Reload(t, u.ID).ProhibitLogin)
		}
	})

	t.Run("the audit of the box", func(t *testing.T) {
		adminflagtest.Reset(t)
		doer, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "target", false)
		password := util.CryptoRandomString(24)
		for _, c := range []struct {
			name    string
			changed bool // the box
			marker  func(was string) url.Values
			events  int // after the edit
		}{
			{"a changed box", true, func(was string) url.Values { return url.Values{marker: {was}} }, 1},
			{"an untouched box", false, func(was string) url.Values { return url.Values{marker: {was}} }, 1},
			{"a missing marker", true, func(string) url.Values { return url.Values{} }, 1},
			{"an invalid marker", true, func(string) url.Values { return url.Values{marker: {"maybe"}} }, 1},
			{"a changed box again", true, func(was string) url.Values { return url.Values{marker: {was}} }, 2},
		} {
			form, was := get(t, doer, u.ID)
			form.ProhibitLogin = form.ProhibitLogin != c.changed
			form.FullName, form.Password = c.name, password
			ctx, _ := post(t, doer, u.ID, form, c.marker(was))
			stored(t, ctx)
			assert.Equal(t, c.name, adminflagtest.Reload(t, u.ID).FullName)
			list := adminflagtest.EventsOf(t, adminflag.ActionProhibitLoginSet)
			require.Len(t, list, c.events, c.name)
			assert.Equal(t, doer.ID, list[c.events-1].ActorID)
			assert.Equal(t, u.ID, list[c.events-1].ScopeID)
		}

		var all []*audit_model.Event
		require.NoError(t, db.GetEngine(t.Context()).Find(&all))
		for _, e := range all {
			if strings.Contains(e.Message+e.Metadata, password) { // never print the event
				t.Errorf("event %s holds the password", e.Action)
			}
		}
	})

	for _, c := range []struct {
		name, newName, shown string
		rename               func(ctx gocontext.Context, u *user_model.User, newName string, doer *user_model.User) error
	}{
		{"before the name is written", "renamed", "regular-two", func(gocontext.Context, *user_model.User, string, *user_model.User) error {
			return errors.New("x17f rename stop")
		}},
		{"after the spelling is written", "Regular-Two", "Regular-Two", func(ctx gocontext.Context, u *user_model.User, newName string, doer *user_model.User) error {
			if err := user_service.RenameUser(ctx, u, newName, doer); err != nil {
				return err
			}
			return errors.New("x17f rename stop")
		}},
	} {
		t.Run("a rename that fails "+c.name, func(t *testing.T) {
			adminflagtest.Reset(t)
			doer, r2 := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "regular-two", true)
			calls := 0
			defer test.MockVariableValue(&renameUser, func(ctx gocontext.Context, u *user_model.User, newName string, doer *user_model.User) error {
				calls++
				return c.rename(ctx, u, newName, doer)
			})()
			form, was := get(t, doer, r2.ID)
			form.Admin, form.UserName, form.FullName = false, c.newName, "Edited"
			ctx, location := post(t, doer, r2.ID, form, url.Values{marker: {was}})
			assert.Equal(t, 1, calls)
			assert.Contains(t, ctx.Flash.ErrorMsg, "slithub.admin.rename_failed")
			assert.Empty(t, ctx.Flash.SuccessMsg)
			assert.Equal(t, setting.AppSubURL+"/-/admin/users/"+strconv.FormatInt(r2.ID, 10)+"/edit", location)

			form, _ = get(t, doer, r2.ID) // the page that the redirect opens
			assert.Equal(t, c.shown, form.UserName)
			assert.Equal(t, "Edited", form.FullName)
			assert.False(t, form.Admin)
			byName, err := user_model.GetUserByName(t.Context(), "regular-two")
			require.NoError(t, err)
			assert.Equal(t, r2.ID, byName.ID)
			adminflagtest.Events(t, map[string]int64{"user_demote": 1, "user:status:admin": 1})
		})
	}
}
