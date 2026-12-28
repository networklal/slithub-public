// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package admin // slithub: BR-IAM-02-006

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/auth/source/ldap"
	"gitea.dev/services/auth/source/smtp"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func slithubAdminCtx(t *testing.T, path string, form *forms.AuthenticationForm, values url.Values) (*context.Context, *httptest.ResponseRecorder) {
	ctx, resp := contexttest.MockContext(t, path, contexttest.MockContextOption{Render: templates.PageRenderer(), SessionStore: session.NewMockMemStore("s45b")})
	ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	ctx.Data["PageIsAdmin"] = true
	contexttest.MockRequestPostForm(ctx.Req, values)
	if form != nil {
		web.SetForm(ctx, form)
	}
	return ctx, resp
}

func slithubPage(t *testing.T, resp *httptest.ResponseRecorder) *goquery.Document {
	require.Equal(t, http.StatusOK, resp.Code)
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(resp.Body.String()))
	require.NoError(t, err)
	require.Equal(t, 1, doc.Find(`form input[name="name"], form input[id="auth_name"]`).Length(), "the form is rendered")
	return doc
}

func slithubChecked(doc *goquery.Document, name string) bool {
	_, ok := doc.Find(`input[name="` + name + `"]`).Attr("checked")
	return ok
}

// TestSkipVerifyOfTheSelectedType: the LDAP box and the SMTP box are two fields, so the box of the pane that is not
// selected never decides certificate validation, in both directions (contract S45b D13).
func TestSkipVerifyOfTheSelectedType(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	create := func(name string, typ auth.Type, ldapBox, smtpBox bool) *auth.Source {
		ctx, resp := slithubAdminCtx(t, "POST /-/admin/auths/new", &forms.AuthenticationForm{
			Type: int(typ), Name: name, Host: "ldap.test", Port: 636, SecurityProtocol: 1, UserBase: "dc=test",
			SMTPAuth: "PLAIN", SMTPHost: "smtp.test", SMTPPort: 465, SkipVerify: ldapBox, SMTPSkipVerify: smtpBox,
		}, nil)
		NewAuthSourcePost(ctx)
		require.Equal(t, http.StatusSeeOther, resp.Code, name)
		return unittest.AssertExistsAndLoadBean(t, &auth.Source{Name: name})
	}
	assert.False(t, create("s45b-l1", auth.LDAP, false, true).Cfg.(*ldap.Source).SkipVerify)
	assert.True(t, create("s45b-l2", auth.LDAP, true, false).Cfg.(*ldap.Source).SkipVerify)
	assert.False(t, create("s45b-s1", auth.SMTP, true, false).Cfg.(*smtp.Source).SkipVerify)
	assert.True(t, create("s45b-s2", auth.SMTP, false, true).Cfg.(*smtp.Source).SkipVerify)

	ctx, resp := slithubAdminCtx(t, "POST /-/admin/auths/new", &forms.AuthenticationForm{
		Type: int(auth.LDAP), Name: "s45b-l3", Host: "ldap.test", Port: 636, SecurityProtocol: 1, SkipVerify: true,
		SlithubTLSMinVersion: "1.3", SlithubTLSMaxVersion: "1.2",
	}, nil)
	NewAuthSourcePost(ctx)
	doc := slithubPage(t, resp)
	assert.Equal(t, 1, doc.Find(`input[name="skip_verify"]`).Length())
	assert.True(t, slithubChecked(doc, "skip_verify"))
	assert.False(t, slithubChecked(doc, "smtp_skip_verify"), "the refusal does not tick the box of another type")
	warning := doc.Find("[data-tls-warning]")
	require.Equal(t, 1, warning.Length())
	assert.False(t, warning.Parent().HasClass("tw-hidden"), "the warning is visible")
}

// TestNewAndEditHeadingAndFocus: one h1 on both pages and no autofocus on a fresh one, so the first Tab reaches the
// skip link of X17e.
func TestNewAndEditHeadingAndFocus(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	src := &auth.Source{Type: auth.LDAP, Name: "s45b-head", Cfg: &ldap.Source{}}
	require.NoError(t, auth.CreateSource(t.Context(), src))

	ctx, resp := slithubAdminCtx(t, "-/admin/auths/new", nil, nil)
	NewAuthSource(ctx)
	doc := slithubPage(t, resp)
	assert.Equal(t, 1, doc.Find("h1").Length())
	assert.Equal(t, 0, doc.Find("[autofocus]").Length())

	ctx, resp = slithubAdminCtx(t, "-/admin/auths/"+strconv.FormatInt(src.ID, 10), nil, nil)
	ctx.SetPathParam("authid", strconv.FormatInt(src.ID, 10))
	EditAuthSource(ctx)
	doc = slithubPage(t, resp)
	assert.Equal(t, 1, doc.Find("h1").Length())
	assert.Equal(t, 0, doc.Find("[autofocus]").Length())
}

// TestRefusedEditKeepsTheAttempt: every refusal of an update shows the submitted non-secret values, saves nothing and
// sends no typed secret back (contract S45b D14).
func TestRefusedEditKeepsTheAttempt(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	// secret-scan:fixture
	stored := &ldap.Source{Name: "s45b-edit", Host: "stored.test", Port: 636, SecurityProtocol: ldap.SecurityProtocolLDAPS, BindDN: "cn=x", BindPassword: "fakestoredmarker", UserBase: "dc=stored", Filter: "(uid=%s)"}
	src := &auth.Source{Type: auth.LDAP, Name: "s45b-edit", Cfg: stored}
	require.NoError(t, auth.CreateSource(t.Context(), src))

	attempt := func() *forms.AuthenticationForm {
		return &forms.AuthenticationForm{
			Type: int(auth.LDAP), Name: "s45b-renamed", Host: "other.test", Port: 1636, SecurityProtocol: 1, BindDN: "cn=x",
			BindPassword: "fakepasswordmarker", // secret-scan:fixture
			UserBase:     "dc=other", Filter: "(cn=%s)", AttributeMail: "mail", SkipVerify: true, IsActive: true,
			SlithubTLSMinVersion: "1.2", SlithubTLSMaxVersion: "1.3", SlithubTLSCiphers: "TLS_NO_SUCH_SUITE",
		}
	}
	for name, tc := range map[string]struct {
		change       func(*forms.AuthenticationForm)
		binding      bool
		needPassword bool
	}{
		"cipher":   {change: func(*forms.AuthenticationForm) {}},
		"range":    {change: func(f *forms.AuthenticationForm) { f.SlithubTLSMinVersion, f.SlithubTLSMaxVersion = "1.3", "1.2" }},
		"binding":  {change: func(*forms.AuthenticationForm) {}, binding: true},
		"password": {change: func(f *forms.AuthenticationForm) { f.SlithubTLSCiphers, f.BindPassword = "", "" }, needPassword: true},
	} {
		f := attempt()
		tc.change(f)
		ctx, resp := slithubAdminCtx(t, "POST /-/admin/auths/"+strconv.FormatInt(src.ID, 10), f, url.Values{"slithub_signin_enabled": {""}})
		ctx.SetPathParam("authid", strconv.FormatInt(src.ID, 10))
		if tc.binding {
			middleware.AssignForm(f, ctx.Data)
			ctx.Data["HasError"], ctx.Data["ErrorMsg"] = true, "refused"
		}
		EditAuthSourcePost(ctx)
		doc := slithubPage(t, resp)

		for field, want := range map[string]string{
			"name": "s45b-renamed", "host": "other.test", "port": "1636", "user_base": "dc=other", "filter": "(cn=%s)",
			"tls_ciphers": f.SlithubTLSCiphers, "bind_password": "",
		} {
			got, _ := doc.Find(`input[name="` + field + `"]`).Attr("value")
			assert.Equal(t, want, got, "%s: %s", name, field)
		}
		for field, want := range map[string]string{"tls_min_version": f.SlithubTLSMinVersion, "tls_max_version": f.SlithubTLSMaxVersion} {
			got, _ := doc.Find(`select[name="` + field + `"] option[selected]`).Attr("value")
			assert.Equal(t, want, got, "%s: %s", name, field)
		}
		assert.True(t, slithubChecked(doc, "skip_verify"), name)
		assert.True(t, slithubChecked(doc, "is_active"), name)
		assert.False(t, slithubChecked(doc, "slithub_signin_enabled"), name)
		assert.False(t, doc.Find("[data-tls-warning]").Parent().HasClass("tw-hidden"), name)
		described, _ := doc.Find("#bind_password").Attr("aria-describedby")
		assert.Equal(t, tc.needPassword, described == "slithub-auth-error", name)
		for _, secret := range []string{"fakepasswordmarker", "fakestoredmarker"} {
			assert.False(t, strings.Contains(resp.Body.String(), secret), "%s: the response holds a secret marker", name)
		}

		saved := unittest.AssertExistsAndLoadBean(t, &auth.Source{ID: src.ID})
		assert.Equal(t, "s45b-edit", saved.Name, name)
		assert.Equal(t, "stored.test", saved.Cfg.(*ldap.Source).Host, name)
		assert.False(t, saved.Cfg.(*ldap.Source).SkipVerify, name)
	}
}

// TestRefusedEditPageData: a refused update keeps the security protocol menu, and no typed secret is left in the page
// data, where the refusal renderer would otherwise put the raw form back (contract S45b D14).
func TestRefusedEditPageData(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	src := &auth.Source{Type: auth.LDAP, Name: "s45b-data", Cfg: &ldap.Source{Host: "ldap.test", Port: 636, SecurityProtocol: ldap.SecurityProtocolLDAPS}}
	require.NoError(t, auth.CreateSource(t.Context(), src))
	id := strconv.FormatInt(src.ID, 10)
	const password, client = "fakepasswordmarker", "fakeclientmarker" // secret-scan:fixture

	for name, typ := range map[string]auth.Type{"ldap": auth.LDAP, "oauth2": auth.OAuth2} {
		form := &forms.AuthenticationForm{
			Type: int(typ), Name: "org-999999", Host: "ldap.test", Port: 636, SecurityProtocol: 1,
			BindPassword: password, Oauth2Secret: client, Oauth2Provider: "github",
		}
		ctx, resp := slithubAdminCtx(t, "POST /-/admin/auths/"+id, form, nil)
		ctx.SetPathParam("authid", id)
		middleware.AssignForm(form, ctx.Data) // as the binding does
		EditAuthSourcePost(ctx)
		doc := slithubPage(t, resp) // refused: the name is reserved

		if typ == auth.LDAP {
			assert.Equal(t, 3, doc.Find(`input[name="security_protocol"] ~ .menu .item`).Length(), "protocol menu")
		}
		for key, value := range ctx.Data {
			assert.False(t, value == password || value == client, "%s: page data %q holds a typed secret", name, key)
		}
	}
}
