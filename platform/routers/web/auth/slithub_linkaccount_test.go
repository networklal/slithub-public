// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth // slithub: BR-IAM-02-026

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"
	"gitea.dev/services/auth/source/oauth2"
	saml_source "gitea.dev/services/auth/source/saml"
	gitea_context "gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"
	slithub_directory "gitea.dev/services/slithub/directory"

	"github.com/markbates/goth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/builder"
)

func TestSlithubLinkRegisterRefusedWhenMarked(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.Service.DisableRegistration, false)()
	defer test.MockVariableValue(&setting.Service.AllowOnlyInternalRegistration, false)()
	defer test.MockVariableValue(&setting.Service.EnableCaptcha, false)()
	// the link data must name a source that exists, or the link is refused with 404 (BR-IAM-03-001)
	src := &auth_model.Source{Type: auth_model.OAuth2, Name: "x18c-link", Cfg: &oauth2.Source{Provider: "github"}}
	require.NoError(t, auth_model.CreateSource(t.Context(), src))
	register := func(t *testing.T, name string, marked bool) int {
		sess := session.NewMockMemStore("x10b-link-" + name)
		ctx, resp := contexttest.MockContext(t, "POST /user/link_account_signup", contexttest.MockContextOption{SessionStore: sess})
		g := goth.User{Provider: "corp", UserID: "id-" + name, Email: name + "@example.com", NickName: name}
		if marked {
			slithub_directory.MarkAutoRegisterRefused(&g)
		}
		require.NoError(t, Oauth2SetLinkAccountData(ctx, LinkAccountData{AuthSourceID: src.ID, GothUser: g}))
		// secret-scan:fixture test-only value
		web.SetForm(ctx, &forms.RegisterForm{UserName: name, Email: name + "@example.com", Password: "x10b-Passw0rd!", Retype: "x10b-Passw0rd!"})
		LinkAccountPostRegister(ctx)
		return resp.Code
	}
	for _, title := range []string{
		"BR-IAM-02-026 #4 the link page's register tab creates no account for a provider without auto-registration",
		"BR-IAM-03-004 #7 the link page's register tab creates no account for a SAML source with auto-registration off",
	} {
		t.Run(title, func(t *testing.T) {
			assert.Equal(t, http.StatusForbidden, register(t, "x10b-marked", true))
			unittest.AssertNotExistsBean(t, &user_model.User{LowerName: "x10b-marked"})
		})
	}
	t.Run("without the mark the existing path runs", func(t *testing.T) {
		code := register(t, "x10b-plain", false)
		assert.NotEqual(t, http.StatusForbidden, code)
		assert.NotEqual(t, http.StatusNotFound, code)
	})
}

// BR-IAM-03-001 001-C33
func TestSlithubLinkRefusedWhenOverridden(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.Service.DisableRegistration, false)()
	defer test.MockVariableValue(&setting.Service.AllowOnlyInternalRegistration, false)()
	defer test.MockVariableValue(&setting.Service.EnableCaptcha, false)()
	defer test.MockVariableValue(&setting.Service.RequireExternalRegistrationPassword, true)()
	// secret-scan:fixture test-only value
	const password = "x18c-Passw0rd!"

	pem, key, err := saml_source.GenerateSPKeyPair("x18c", 30)
	require.NoError(t, err)
	source := func(name string, orgID int64) *auth_model.Source {
		src := &auth_model.Source{Type: auth_model.SAML, Name: name, IsActive: true, Cfg: &saml_source.Source{OrgID: orgID, SSOURL: "https://idp.example.com/sso", CertificatePEM: pem, SPKeyEncrypted: key, SPCertificatePEM: pem}}
		require.NoError(t, auth_model.CreateSource(t.Context(), src))
		return src
	}
	orgSrc, corp := source("org-3", 3), source("corp", 0)
	setCorp := func(active bool) {
		_, err := db.GetEngine(t.Context()).ID(corp.ID).Cols("is_active").Update(&auth_model.Source{IsActive: active})
		require.NoError(t, err)
	}
	newUser := func(name string) *user_model.User {
		u := &user_model.User{Name: name, Email: name + "@example.com", Passwd: password}
		require.NoError(t, user_model.CreateUser(t.Context(), u, &user_model.Meta{}))
		return u
	}
	// call runs handler with a link session of the organisation source for name.
	call := func(t *testing.T, name string, form any, second *user_model.User, handler func(*gitea_context.Context)) (int, session.Store) {
		sess := session.NewMockMemStore("x18c-" + name)
		ctx, resp := contexttest.MockContext(t, "POST /user/link_account", contexttest.MockContextOption{SessionStore: sess})
		g := goth.User{Provider: orgSrc.Name, UserID: "id-" + name, Email: name + "@example.com", NickName: name}
		require.NoError(t, Oauth2SetLinkAccountData(ctx, LinkAccountData{AuthSourceID: orgSrc.ID, GothUser: g}))
		if second != nil {
			require.NoError(t, sess.Set("twofaUid", second.ID))
			require.NoError(t, sess.Set("twofaRemember", false))
			require.NoError(t, sess.Set("linkAccount", true))
		}
		web.SetForm(ctx, form)
		handler(ctx)
		return resp.Code, sess
	}
	// linked counts the links of the organisation source for a user (0: any); the table has no id column
	linked := func(t *testing.T, userID int64) int64 {
		n, err := db.GetEngine(t.Context()).Where("login_source_id = ?", orgSrc.ID).And(builder.If(userID != 0, builder.Eq{"user_id": userID})).Count(new(user_model.ExternalLoginUser))
		require.NoError(t, err)
		return n
	}
	refusedChecks := func(t *testing.T, code int, sess session.Store) {
		assert.Equal(t, http.StatusNotFound, code)
		assert.Nil(t, sess.Get("linkAccountData"))
		assert.Nil(t, sess.Get("twofaUid"))
		assert.Zero(t, linked(t, 0))
	}
	unlink := func() {
		_, err := db.GetEngine(t.Context()).Where("login_source_id = ?", orgSrc.ID).Delete(new(user_model.ExternalLoginUser))
		require.NoError(t, err)
	}
	const prefix = "BR-IAM-03-001 #15 a link session of an organisation source is refused once an instance source is active: "

	t.Run(prefix+"sign-in", func(t *testing.T) {
		u := newUser("x18c-signin")
		form := &forms.SignInForm{UserName: u.Name, Password: password}
		setCorp(true)
		code, sess := call(t, "signin", form, nil, LinkAccountPostSignIn)
		refusedChecks(t, code, sess)
		setCorp(false)
		code, _ = call(t, "signin2", form, nil, LinkAccountPostSignIn)
		assert.NotEqual(t, http.StatusNotFound, code)
		assert.EqualValues(t, 1, linked(t, u.ID))
		unlink()
	})
	t.Run(prefix+"registration", func(t *testing.T) {
		form := &forms.RegisterForm{UserName: "x18c-new", Email: "x18c-new@example.com", Password: password, Retype: password}
		setCorp(true)
		code, sess := call(t, "register", form, nil, LinkAccountPostRegister)
		refusedChecks(t, code, sess)
		unittest.AssertNotExistsBean(t, &user_model.User{LowerName: "x18c-new"})
		setCorp(false)
		call(t, "register2", form, nil, LinkAccountPostRegister)
		unittest.AssertExistsAndLoadBean(t, &user_model.User{LowerName: "x18c-new"})
		unlink()
	})
	t.Run(prefix+"pending second factor", func(t *testing.T) {
		u := newUser("x18c-second")
		scratch := func() *forms.TwoFactorScratchAuthForm {
			tfa := &auth_model.TwoFactor{UID: u.ID}
			_, err := db.GetEngine(t.Context()).Where("uid = ?", u.ID).Delete(new(auth_model.TwoFactor))
			require.NoError(t, err)
			token, err := tfa.GenerateScratchToken()
			require.NoError(t, err)
			require.NoError(t, auth_model.NewTwoFactor(t.Context(), tfa))
			return &forms.TwoFactorScratchAuthForm{Token: token}
		}
		setCorp(true)
		code, sess := call(t, "second", scratch(), u, TwoFactorScratchPost)
		refusedChecks(t, code, sess)
		setCorp(false)
		code, _ = call(t, "second2", scratch(), u, TwoFactorScratchPost)
		assert.NotEqual(t, http.StatusNotFound, code)
		assert.EqualValues(t, 1, linked(t, u.ID))
	})
}
