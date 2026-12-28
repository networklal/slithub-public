// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package admin_test // slithub: BR-ORG-02-027

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_share "gitea.dev/models/slithub/share"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/session"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/routers/web"
	"gitea.dev/services/context"
	"gitea.dev/services/slithub/adminflag/adminflagtest"
	slithub_auth "gitea.dev/services/slithub/auth"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEditUserRouteShareRefused: BR-ORG-02-027 Rule 4 (contract X17 4.6, A-273): an administrator posts the edit form
// of an account through the real web router. When a share refuses the visibility, or its check fails, nothing of the
// form is stored; the refusal names the share on the edit page. Without the share the same form is stored.
func TestEditUserRouteShareRefused(t *testing.T) {
	adminflagtest.Reset(t)
	require.NoError(t, db.TruncateBeans(t.Context(), new(slithub_share.Share)))
	doer, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "target", false)
	repo, org := adminflagtest.Own(t, u)
	require.False(t, repo.IsPrivate)
	require.Equal(t, structs.VisibleTypePublic, u.Visibility)
	require.Equal(t, structs.VisibleTypePublic, adminflagtest.Reload(t, org.ID).Visibility)
	share := &slithub_share.Share{Kind: slithub_share.KindRepo, TargetID: repo.ID, GroupID: org.ID, MaxRole: "read", CreatedBy: u.ID}
	require.NoError(t, db.Insert(t.Context(), share))

	// the administrator is signed in, has a second factor and confirmed the access just now
	require.NoError(t, db.Insert(t.Context(), &auth_model.TwoFactor{UID: doer.ID, Secret: util.CryptoRandomString(16)}))
	sess := session.NewMockMemStore("x17-admin-edit")
	require.NoError(t, sess.Set(session.KeyUID, doer.ID))
	require.NoError(t, slithub_auth.Touch(sess, time.Now()))

	routes := web.Routes()
	userLink := "/-/admin/users/" + strconv.FormatInt(u.ID, 10)
	form := url.Values{
		"login_type": {"0-0"}, "user_type": {"User"}, "user_name": {"renamed"}, "full_name": {"Edited"}, "email": {"new-address@example.com"},
		"password": {util.CryptoRandomString(24)}, "website": {"https://example.com/new"}, "location": {"new location"}, "max_repo_creation": {"7"},
		"active": {"on"}, "allow_create_organization": {"on"}, "prohibit_login": {"on"}, "slithub_prohibit_login_was": {"false"},
		"visibility": {strconv.Itoa(int(structs.VisibleTypePrivate))},
	}
	// post sends the form as the browser does and returns the answer and the flash message for the next page
	post := func() (*httptest.ResponseRecorder, *middleware.Flash) {
		ctx := reqctx.NewRequestContextForTest(t)
		ctx.SetContextValue(session.MockStoreContextKey, sess)
		req := httptest.NewRequest(http.MethodPost, userLink+"/edit", strings.NewReader(form.Encode())).WithContext(ctx)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		resp := httptest.NewRecorder()
		routes.ServeHTTP(resp, req)
		for _, line := range resp.Header().Values("Set-Cookie") {
			if c, err := http.ParseSetCookie(line); err == nil && c.Name == context.CookieNameFlash {
				val, err := url.QueryUnescape(c.Value)
				require.NoError(t, err)
				return resp, middleware.ParseCookieFlashMessage(val)
			}
		}
		return resp, nil
	}
	before := adminflagtest.Read(t, u.ID)

	resp, flash := post()
	require.Equal(t, http.StatusSeeOther, resp.Code)
	assert.Equal(t, userLink+"/edit", resp.Header().Get("Location"))
	require.NotNil(t, flash)
	assert.Contains(t, flash.ErrorMsg, "data-slithub-refusal")
	assert.Contains(t, flash.ErrorMsg, "rule share_visibility: target/kept is shared with org-target,")
	assert.Contains(t, flash.ErrorMsg, `href="/target/kept/settings/groups"`)
	assert.Empty(t, flash.SuccessMsg)
	adminflagtest.Unchanged(t, u.ID, before, "a refused edit")

	_, err := db.GetEngine(t.Context()).ID(share.ID).Cols("group_id").Update(&slithub_share.Share{GroupID: 999999})
	require.NoError(t, err)
	resp, flash = post()
	assert.Equal(t, http.StatusNotFound, resp.Code, "the check itself fails: ServerError answers 404 for a missing group")
	assert.Nil(t, flash)
	adminflagtest.Unchanged(t, u.ID, before, "an edit whose check failed")

	require.NoError(t, db.TruncateBeans(t.Context(), new(slithub_share.Share)))
	resp, flash = post()
	require.Equal(t, http.StatusSeeOther, resp.Code)
	assert.Equal(t, userLink, resp.Header().Get("Location"))
	require.NotNil(t, flash)
	assert.Empty(t, flash.ErrorMsg)
	assert.NotEmpty(t, flash.SuccessMsg)
	after := adminflagtest.Reload(t, u.ID)
	assert.Equal(t, structs.VisibleTypePrivate, after.Visibility)
	assert.Equal(t, "renamed", after.Name)
	assert.Equal(t, "Edited", after.FullName)
	assert.Equal(t, "new-address@example.com", after.Email)
	assert.Equal(t, 7, after.MaxRepoCreation)
	assert.True(t, after.ProhibitLogin)
}
