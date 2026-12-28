// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package admin // slithub: BR-IAM-02-006

import (
	"net/http"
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
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewLDAPSourceErrorEchoesNoSecret renders the real new-source page after each kind of refusal: the bind password
// and text pasted into a TLS field are nowhere in the response, ordinary values stay. The values are harmless markers.
// The response is never printed.
func TestNewLDAPSourceErrorEchoesNoSecret(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, auth.CreateSource(t.Context(), &auth.Source{Type: auth.LDAP, Name: "s45b-taken", Cfg: &ldap.Source{}}))

	const (
		password = "fakepasswordmarker" // secret-scan:fixture
		pasted   = "-----BEGIN FAKE MARKER-----fakekeymarker-----END FAKE MARKER-----"
		bare     = "fakebodymarker"
		oauth    = "fakeclientmarker"
	)
	form := func() *forms.AuthenticationForm {
		return &forms.AuthenticationForm{
			Type: int(auth.LDAP), Name: "s45b-new", Host: "kept-host.test", Port: 636, SecurityProtocol: 1,
			BindPassword: password, Oauth2Secret: oauth, SlithubTLSCAFile: "/kept/ca.pem", SlithubTLSMinVersion: "1.2",
			SlithubTLSCiphers: "TLS_KEPT_SUITE_NAME", SlithubTLSCertFile: bare, SlithubTLSKeyFile: pasted,
		}
	}
	for name, tc := range map[string]struct {
		change  func(*forms.AuthenticationForm)
		binding bool
		kept    []string
	}{
		"tls check":      {change: func(*forms.AuthenticationForm) {}, kept: []string{"/kept/ca.pem", "TLS_KEPT_SUITE_NAME"}},
		"pasted in list": {change: func(f *forms.AuthenticationForm) { f.SlithubTLSCiphers = pasted }, kept: []string{"/kept/ca.pem"}},
		"pasted in ca":   {change: func(f *forms.AuthenticationForm) { f.SlithubTLSCAFile = "/x" + pasted }},
		"timeout":        {change: func(f *forms.AuthenticationForm) { f.LDAPTimeout = -1 }, kept: []string{"/kept/ca.pem"}},
		"binding":        {change: func(*forms.AuthenticationForm) {}, binding: true, kept: []string{"/kept/ca.pem"}},
		"oauth2": {change: func(f *forms.AuthenticationForm) {
			f.Type, f.Oauth2Provider, f.OpenIDConnectAutoDiscoveryURL = int(auth.OAuth2), "openidConnect", "ftp://kept-discovery.test"
		}, kept: []string{"ftp://kept-discovery.test"}},
		"name taken": {change: func(f *forms.AuthenticationForm) {
			f.Name, f.SlithubTLSCAFile, f.SlithubTLSCiphers, f.SlithubTLSCertFile, f.SlithubTLSKeyFile = "s45b-taken", "", "", "", ""
		}},
	} {
		ctx, resp := contexttest.MockContext(t, "POST /-/admin/auths/new", contexttest.MockContextOption{Render: templates.PageRenderer(), SessionStore: session.NewMockMemStore("s45b")})
		ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
		f := form()
		tc.change(f)
		web.SetForm(ctx, f)
		if tc.binding { // what the binding middleware leaves behind when the form does not validate
			middleware.AssignForm(f, ctx.Data)
			ctx.Data["HasError"], ctx.Data["ErrorMsg"] = true, "refused"
		}
		NewAuthSourcePost(ctx)

		body := resp.Body.String()
		require.Equal(t, http.StatusOK, resp.Code, name)
		require.True(t, strings.Contains(body, `id="bind_password"`) && strings.Contains(body, "kept-host.test"), "%s: the form is rendered", name)
		for _, secret := range []string{password, "fakekeymarker", bare, oauth} {
			assert.False(t, strings.Contains(body, secret), "%s: the response holds %s", name, secret)
		}
		for _, kept := range tc.kept {
			assert.True(t, strings.Contains(body, kept), "%s: the response lost %s", name, kept)
		}
	}
}
