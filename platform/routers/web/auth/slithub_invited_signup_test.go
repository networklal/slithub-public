// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth // slithub: BR-IAM-02-001

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_share "gitea.dev/models/slithub/share"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/glob"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/auth/source/oauth2"
	gitea_context "gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"
	"gitea.dev/services/mailer"
	sender_service "gitea.dev/services/mailer/sender"
	slithub_invite "gitea.dev/services/slithub/invite"

	"github.com/markbates/goth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const invitedPassword = "w19-Passw0rd!" // secret-scan:fixture test-only value

func closedSignUp(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor), new(slithub_share.Invitation), new(organization.TeamInvite)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	t.Cleanup(test.MockVariableValue(&setting.Service.DisableRegistration, true))
	t.Cleanup(test.MockVariableValue(&setting.Service.EnablePasswordSignInForm, true)) // the default of auth.password_signin_enabled
	t.Cleanup(test.MockVariableValue(&setting.Service.AllowOnlyExternalRegistration, false))
	t.Cleanup(test.MockVariableValue(&setting.Service.EnableCaptcha, false))
	t.Cleanup(test.MockVariableValue(&setting.MailService, &setting.Mailer{}))
	t.Cleanup(test.MockVariableValue(&mailer.SendAsync, func(...*sender_service.Message) {}))
}

// invitedLink sends a project invitation of the site administrator and returns its accept link with a known token.
func invitedLink(t *testing.T, email, token string) string {
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	res, err := slithub_invite.Invite(t.Context(), admin, slithub_invite.Target{Repo: repo, SignUp: true}, email, "developer", time.Time{})
	require.NoError(t, err)
	_, err = db.Exec(t.Context(), "UPDATE slithub_invitation SET token_hash = ? WHERE id = ?", slithub_share.HashToken(token), res.ID)
	require.NoError(t, err)
	return "/repo/invite/" + token
}

func redirectCookie(ctx *gitea_context.Context, link string) {
	if link == "" {
		return
	}
	rec := httptest.NewRecorder()
	middleware.SetRedirectToCookie(rec, link)
	for _, c := range rec.Result().Cookies() {
		ctx.Req.AddCookie(c)
	}
}

func TestSlithubInvitedSignUpPages(t *testing.T) {
	closedSignUp(t)
	link := invitedLink(t, "pages@example.com", "w19pagestoken")
	page := func(path, param, cookie string, handler func(*gitea_context.Context)) *gitea_context.Context {
		if param != "" {
			path += "?redirect_to=" + url.QueryEscape(param)
		}
		ctx, resp := contexttest.MockContext(t, "GET "+path, contexttest.MockContextOption{SessionStore: session.NewMockMemStore("w19-pages")})
		redirectCookie(ctx, cookie)
		handler(ctx)
		assert.Equal(t, http.StatusOK, resp.Code)
		return ctx
	}
	for _, c := range []struct{ param, cookie string }{{link, ""}, {"", link}} {
		ctx := page("/user/login", c.param, c.cookie, SignIn)
		assert.Equal(t, true, ctx.Data["ShowRegistrationButton"], "%+v", c)
		ctx = page("/user/sign_up", c.param, c.cookie, SignUp)
		assert.Equal(t, false, ctx.Data["DisableRegistration"], "%+v", c)
		assert.Equal(t, "pages@example.com", ctx.Data["email"])
	}
	for _, param := range []string{"", "/repo/invite/invented", "https://evil.example" + link} {
		ctx := page("/user/login", param, "", SignIn)
		assert.NotEqual(t, true, ctx.Data["ShowRegistrationButton"], param)
		ctx = page("/user/sign_up", param, "", SignUp)
		assert.Equal(t, true, ctx.Data["DisableRegistration"], param)
		assert.Nil(t, ctx.Data["email"], param)
	}
}

func TestSlithubInvitedSignUpPost(t *testing.T) {
	closedSignUp(t)
	type post struct{ link, name, email, password, retype string }
	send := func(t *testing.T, p post) (*gitea_context.Context, *httptest.ResponseRecorder) {
		if p.password == "" {
			p.password, p.retype = invitedPassword, invitedPassword
		}
		ctx, resp := contexttest.MockContext(t, "POST /user/sign_up", contexttest.MockContextOption{SessionStore: session.NewMockMemStore("w19-" + p.name)})
		redirectCookie(ctx, p.link)
		web.SetForm(ctx, &forms.RegisterForm{UserName: p.name, Email: p.email, Password: p.password, Retype: p.retype})
		SignUpPost(ctx)
		return ctx, resp
	}
	noAccount := func(t *testing.T, name string) {
		unittest.AssertNotExistsBean(t, &user_model.User{LowerName: name})
	}
	marked := func(email string) int {
		inv := unittest.AssertExistsAndLoadBean(t, &slithub_share.Invitation{Email: email})
		return inv.Signup
	}

	link := invitedLink(t, "post@example.com", "w19posttoken")

	_, resp := send(t, post{name: "w19none", email: "post@example.com"})
	assert.Equal(t, http.StatusForbidden, resp.Code, "no invitation")
	noAccount(t, "w19none")

	ctx, _ := send(t, post{link: link, name: "w19wrong", email: "wrong@example.com"})
	assert.Equal(t, true, ctx.Data["Err_Email"])
	noAccount(t, "w19wrong")

	ctx, _ = send(t, post{link: link, name: "w19short", email: "post@example.com", password: "x", retype: "x"}) // secret-scan:fixture test-only value
	assert.Equal(t, true, ctx.Data["Err_Password"])
	ctx, _ = send(t, post{link: link, name: "w19diff", email: "post@example.com", password: invitedPassword, retype: invitedPassword + "x"})
	assert.Equal(t, true, ctx.Data["Err_Password"])
	func() {
		defer test.MockVariableValue(&setting.Service.EmailDomainBlockList, []glob.Glob{glob.MustCompile("example.com")})()
		send(t, post{link: link, name: "w19blocked", email: "post@example.com"})
	}()
	for _, name := range []string{"w19short", "w19diff", "w19blocked"} {
		noAccount(t, name)
	}
	assert.Equal(t, slithub_share.SignupOpen, marked("post@example.com"), "no refusal leaves a mark")

	_, resp = send(t, post{link: link, name: "w19ok", email: "post@example.com"})
	assert.Equal(t, http.StatusSeeOther, resp.Code)
	assert.Equal(t, link, test.RedirectURL(resp))
	assert.True(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{LowerName: "w19ok"}).IsActive)

	capped := invitedLink(t, "cap@example.com", "w19captoken")
	func() {
		registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySignupUserCap, Value: int64(1)}})
		defer registry.Replace(nil)
		send(t, post{link: capped, name: "w19cap", email: "cap@example.com"})
	}()
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{LowerName: "w19cap"})
	assert.False(t, u.IsActive)
	held, err := db.GetEngine(t.Context()).Table("slithub_pending_signup").Where("user_id = ?", u.ID).Exist()
	require.NoError(t, err)
	assert.True(t, held)

	manual := invitedLink(t, "manual@example.com", "w19manualtoken")
	defer test.MockVariableValue(&setting.Service.RegisterManualConfirm, true)()
	send(t, post{link: manual, name: "w19manual", email: "manual@example.com"})
	assert.False(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{LowerName: "w19manual"}).IsActive)
}

// The link page never takes an invitation.
func TestSlithubLinkRegisterIgnoresInvitation(t *testing.T) {
	closedSignUp(t)
	link := invitedLink(t, "link@example.com", "w19linktoken")
	src := &auth_model.Source{Type: auth_model.OAuth2, Name: "w19-link", Cfg: &oauth2.Source{Provider: "github"}}
	require.NoError(t, auth_model.CreateSource(t.Context(), src))
	ctx, resp := contexttest.MockContext(t, "POST /user/link_account_signup", contexttest.MockContextOption{SessionStore: session.NewMockMemStore("w19-link")})
	redirectCookie(ctx, link)
	require.NoError(t, Oauth2SetLinkAccountData(ctx, LinkAccountData{AuthSourceID: src.ID, GothUser: goth.User{Provider: "corp", UserID: "w19", Email: "link@example.com", NickName: "w19link"}}))
	web.SetForm(ctx, &forms.RegisterForm{UserName: "w19link", Email: "link@example.com", Password: invitedPassword, Retype: invitedPassword})
	LinkAccountPostRegister(ctx)
	assert.Equal(t, http.StatusForbidden, resp.Code)
	unittest.AssertNotExistsBean(t, &user_model.User{LowerName: "w19link"})
}
