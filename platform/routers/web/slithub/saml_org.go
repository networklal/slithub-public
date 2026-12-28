// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"net/url"

	"gitea.dev/models/auth"
	"gitea.dev/models/organization"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	saml_source "gitea.dev/services/auth/source/saml"
	"gitea.dev/services/context"
	slithub_saml "gitea.dev/services/slithub/saml"
)

const tplOrgSAML templates.TplName = "slithub/org/settings_saml"

// OrgSAMLForm is the form of /org/{org}/settings/saml (contract S19 D7).
type OrgSAMLForm struct {
	middleware.FormDefaultValidator
	SSOURL      string `form:"sso_url"`
	Certificate string `form:"certificate"`
}

// orgSAMLData fills the page data; false (404 written) for a subgroup (D7).
func orgSAMLData(ctx *context.Context) bool {
	org := ctx.Org.Organization
	if grouptree.Depth(org.ID) != 1 {
		ctx.NotFound(nil)
		return false
	}
	ctx.Data["Title"] = ctx.Tr("slithub.saml.org_title")
	ctx.Data["PageIsOrgSettings"] = true
	ctx.Data["PageIsSlithubOrgSAML"] = true
	return true
}

// spURLs shows the service provider entity ID and ACS URL once the source exists (W18-IAM03 D4).
func spURLs(ctx *context.Context, src *auth.Source) {
	if src != nil {
		ctx.Data["SlithubSamlEntityID"], ctx.Data["SlithubSamlACSURL"] = saml_source.SourceURLs(setting.AppURL, src.Name)
	}
}

// OrgSAML shows the organisation's SAML settings (001 #3).
func OrgSAML(ctx *context.Context) {
	if !orgSAMLData(ctx) {
		return
	}
	src, err := slithub_saml.OrgSource(ctx, ctx.Org.Organization.ID)
	if err != nil {
		ctx.ServerError("saml.OrgSource", err)
		return
	}
	if cfg := slithub_saml.Cfg(src); cfg != nil {
		ctx.Data["sso_url"], ctx.Data["certificate"] = cfg.SSOURL, cfg.CertificatePEM
	}
	spURLs(ctx, src)
	ctx.HTML(http.StatusOK, tplOrgSAML)
}

// OrgSAMLPost saves the organisation's SAML source (001 #3); a refused value re-renders the page with the rule text.
func OrgSAMLPost(ctx *context.Context) {
	if !orgSAMLData(ctx) {
		return
	}
	form := web.GetForm[*OrgSAMLForm](ctx)
	err := slithub_saml.SaveOrgSource(ctx, ctx.Doer, ctx.Org.Organization.AsUser(), form.SSOURL, form.Certificate)
	switch {
	case err == nil:
		ctx.Flash.Success(ctx.Tr("slithub.saml.org_saved"))
		ctx.Redirect(ctx.Org.OrgLink+"/settings/saml", http.StatusSeeOther)
	case errors.Is(err, util.ErrPermissionDenied), errors.Is(err, util.ErrNotExist):
		ctx.NotFound(nil)
	case errors.Is(err, util.ErrInvalidArgument):
		ctx.Data["sso_url"], ctx.Data["certificate"] = form.SSOURL, form.Certificate
		ctx.Flash.Error(err.Error(), true)
		src, _ := slithub_saml.OrgSource(ctx, ctx.Org.Organization.ID)
		spURLs(ctx, src)
		ctx.HTML(http.StatusOK, tplOrgSAML)
	default:
		ctx.ServerError("saml.SaveOrgSource", err)
	}
}

// OrgSAMLEntry starts sign-in through the enforced source of an organisation (GET /org/{org}/saml, D8).
func OrgSAMLEntry(ctx *context.Context) {
	org, err := user_model.GetUserByName(ctx, ctx.PathParam("org"))
	if err != nil || !org.IsOrganization() || !organization.HasOrgOrUserVisible(ctx, org, ctx.Doer) {
		ctx.NotFound(nil)
		return
	}
	src, err := slithub_saml.EnforcedSource(ctx, org)
	if err != nil {
		ctx.NotFound(nil)
		return
	}
	if src.IsOAuth2() { // an instance OpenID Connect source overrides (BR-IAM-03-001 Rule 1a)
		ctx.Redirect(setting.AppSubURL+"/user/oauth2/"+url.PathEscape(src.Name), http.StatusSeeOther)
		return
	}
	slithub_saml.StartLogin(ctx, src)
}
