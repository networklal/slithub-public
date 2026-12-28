// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package admin // slithub: BR-IAM-02-006

import (
	"net/http"

	"gitea.dev/models/auth"
	slithub_directory_model "gitea.dev/models/slithub/directory"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	"gitea.dev/services/forms"
	"gitea.dev/services/slithub/ldapdn"
	"gitea.dev/services/slithub/oidcpkce"
)

// slithubScrubAuthEcho drops what a refused source must not send back: the bind password, and text in a TLS
// field that is not a path or a cipher list (pasted key material). It covers the values the binding already put into
// the page data and every later render of form. The caller keeps the unscrubbed form to build the configuration.
func slithubScrubAuthEcho(ctx *context.Context, form *forms.AuthenticationForm) {
	form.BindPassword = ""
	form.SlithubTLSCAFile = ldapdn.ShownPath(form.SlithubTLSCAFile)
	form.SlithubTLSCertFile = ldapdn.ShownPath(form.SlithubTLSCertFile)
	form.SlithubTLSKeyFile = ldapdn.ShownPath(form.SlithubTLSKeyFile)
	form.SlithubTLSCiphers = ldapdn.ShownCiphers(form.SlithubTLSCiphers)
	form.Oauth2Secret = ""
	middleware.AssignForm(*form, ctx.Data)
}

// slithubShowOptions keeps the submitted boxes of the source options on a refused page (contract S45b D14).
func slithubShowOptions(ctx *context.Context) {
	ctx.Data["SlithubSourceOptions"] = &slithub_directory_model.SourceOptions{
		SigninEnabled: ctx.FormBool("slithub_signin_enabled"),
		AutoRegister:  ctx.FormBool("slithub_auto_register"),
	}
}

// slithubShowAttempt makes the edit page of an LDAP source show the submitted values instead of the stored ones, so a
// refused update loses nothing that is not a secret (D14). form is the scrubbed one. It only changes the page data;
// stored stays as read.
func slithubShowAttempt(ctx *context.Context, stored *auth.Source, form forms.AuthenticationForm) {
	shown := *stored
	shown.Name, shown.IsActive, shown.IsSyncEnabled, shown.TwoFactorPolicy = form.Name, form.IsActive, form.IsSyncEnabled, form.TwoFactorPolicy
	shown.Cfg = parseLDAPConfig(form)
	ctx.Data["Source"] = &shown
	ctx.Data["HasTLS"] = shown.HasTLS()
	slithubShowOptions(ctx)
}

// slithubDiscoveryError renders tpl with the discovery error at the address field instead of a page-top flash
// (BR-IAM-02-040, X16g H-08). form is the scrubbed one, never the submitted one (SEC-S45b); cause nil means the
// address is not an http or https URL.
func slithubDiscoveryError(ctx *context.Context, tpl templates.TplName, form forms.AuthenticationForm, typed string, cause error) {
	ctx.Data["Err_DiscoveryURL"] = true
	if cause == nil {
		ctx.Data["SlithubDiscoveryError"] = ctx.Locale.TrString("slithub.auth.oidc_discovery_invalid")
	} else {
		ctx.Data["SlithubDiscoveryError"] = ctx.Locale.TrString("slithub.auth.oidc_discovery_failed", oidcpkce.DiscoveryURL(typed), cause.Error())
	}
	middleware.AssignForm(form, ctx.Data)
	ctx.HTML(http.StatusOK, tpl)
}
