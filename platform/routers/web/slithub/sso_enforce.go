// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	org_service "gitea.dev/services/org"
	slithub_setting "gitea.dev/services/slithub/setting"
	slithub_signin "gitea.dev/services/slithub/signin"
	"gitea.dev/services/slithub/ssoadmin"
	"gitea.dev/services/slithub/ssoenforce"
)

const tplOrgSSO templates.TplName = "slithub/org/sso"

// IdPOnlySwitch is one idp_only.* checkbox of the organisation and instance forms.
type IdPOnlySwitch struct {
	Key, Field, Label string
	On                bool
}

func idpOnlySwitches(orgID int64) []IdPOnlySwitch {
	out := make([]IdPOnlySwitch, 0, len(registry.IdPOnlyKeys))
	for _, key := range registry.IdPOnlyKeys {
		name := key[len("idp_only."):]
		out = append(out, IdPOnlySwitch{Key: key, Field: "idp_only_" + name, Label: "slithub.idp_only." + name + "_label", On: ownBool(key, orgID)})
	}
	return out
}

func idpOnlyValues(ctx *context.Context, orgID int64) map[string]any {
	values := map[string]any{}
	for _, s := range idpOnlySwitches(orgID) {
		if on := ctx.FormBool(s.Field); on != s.On {
			values[s.Key] = on
		}
	}
	return values
}

// ssoError answers a service refusal: a flash and a redirect for a rule, an error page otherwise.
func ssoError(ctx *context.Context, err error, back string) {
	switch {
	case errors.Is(err, util.ErrNotExist):
		ctx.NotFound(err)
	case errors.Is(err, util.ErrPermissionDenied), errors.Is(err, util.ErrInvalidArgument), errors.Is(err, util.ErrUnprocessableContent):
		ctx.Flash.Error(err.Error())
		ctx.Redirect(back)
	default:
		ctx.ServerError("sso", err)
	}
}

// OrgSSO shows /org/{org}/settings/sso: the enforcement form and the managed-user switches (BR-IAM-03-007, -020).
func OrgSSO(ctx *context.Context) {
	org := ctx.Org.Organization
	e, err := ssoadmin.Enforced(ctx, org.ID)
	if err != nil {
		ctx.ServerError("ssoadmin.Enforced", err)
		return
	}
	ctx.Data["Title"] = ctx.Tr("slithub.sso.title")
	ctx.Data["PageIsOrgSettings"] = true
	ctx.Data["PageIsSlithubOrgSSO"] = true
	ctx.Data["SlithubSSOEnforced"] = e != nil
	ctx.Data["SlithubIdPOnly"] = idpOnlySwitches(org.ID)
	ctx.HTML(http.StatusOK, tplOrgSSO)
}

// OrgSSOPost saves the enforcement form or, with form=idp_only, the organisation idp_only.* switches.
func OrgSSOPost(ctx *context.Context) {
	org := ctx.Org.Organization
	back := ctx.Org.OrgLink + "/settings/sso"
	if ctx.FormString("form") == "idp_only" {
		if values := idpOnlyValues(ctx, org.ID); len(values) > 0 {
			if err := slithub_setting.SetMany(ctx, ctx.Doer, slithub_setting.ScopeOfOrg(org.AsUser()), values); err != nil {
				ssoError(ctx, err, back)
				return
			}
		}
		ctx.Flash.Success(ctx.Tr("slithub.sso.saved"))
		ctx.Redirect(back)
		return
	}
	if _, err := ssoadmin.SetEnforcement(ctx, ctx.Doer, org.ID, ctx.FormBool("enforce"), org_service.RemoveOrgUser); err != nil {
		ssoError(ctx, err, back)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.sso.saved"))
	ctx.Redirect(back)
}

// SSOAdminData fills the "Single sign-on" section of /-/admin/config/settings.
func SSOAdminData(ctx *context.Context) {
	e, err := ssoadmin.Enforced(ctx, 0)
	if err != nil {
		ctx.ServerError("ssoadmin.Enforced", err)
		return
	}
	ctx.Data["SlithubSSOInstance"] = e != nil
	ctx.Data["SlithubIdPOnly"] = idpOnlySwitches(0)
}

// SSOAdminPost saves the instance enforcement and the instance idp_only.* switches (POST /-/admin/config/settings/sso).
func SSOAdminPost(ctx *context.Context) {
	back := setting.AppSubURL + "/-/admin/config/settings"
	if values := idpOnlyValues(ctx, 0); len(values) > 0 {
		if err := slithub_setting.SetMany(ctx, ctx.Doer, slithub_setting.ScopeInstance(), values); err != nil {
			ssoError(ctx, err, back)
			return
		}
	}
	e, err := ssoadmin.Enforced(ctx, 0)
	if err != nil {
		ctx.ServerError("ssoadmin.Enforced", err)
		return
	}
	if on := ctx.FormBool("sso_instance"); on != (e != nil) {
		if _, err := ssoadmin.SetEnforcement(ctx, ctx.Doer, 0, on, org_service.RemoveOrgUser); err != nil {
			ssoError(ctx, err, back)
			return
		}
	}
	ctx.Flash.Success(ctx.Tr("slithub.sso.saved"))
	ctx.Redirect(back)
}

// SSOAuthView feeds the authorization forms of the token and SSH key pages (BR-IAM-03-008).
type SSOAuthView struct {
	Units      []ssoadmin.Unit
	Authorized map[string]bool
}

// SSOAuthData is the view for the doer, nil without an enforcing unit that binds the doer.
func SSOAuthData(ctx *context.Context) *SSOAuthView {
	units, err := ssoadmin.DoerUnits(ctx, ctx.Doer)
	if err != nil || len(units) == 0 {
		return nil
	}
	set, err := ssoadmin.AuthorizedSet(ctx, ctx.Doer)
	if err != nil {
		return nil
	}
	return &SSOAuthView{Units: units, Authorized: set}
}

// SSOAuthorizationPost authorizes or revokes one credential of the doer (POST /user/settings/sso_authorizations).
func SSOAuthorizationPost(ctx *context.Context) {
	kind := ctx.FormString("kind")
	back := setting.AppSubURL + "/user/settings/applications"
	if kind == "ssh_key" {
		back = setting.AppSubURL + "/user/settings/keys"
	}
	ownerID, credID := ctx.FormInt64("org_id"), ctx.FormInt64("credential_id")
	var err error
	if ctx.FormString("action") == "revoke" {
		err = ssoadmin.Revoke(ctx, ctx.Doer, ownerID, kind, credID)
	} else {
		_, err = ssoadmin.Authorize(ctx, ctx.Doer, ownerID, kind, credID)
	}
	if err != nil {
		ssoError(ctx, err, back)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.sso.authorized"))
	ctx.Redirect(back)
}

// RefuseGitSSO refuses Git over HTTPS on a resource of an enforcing unit (BR-IAM-03-008 #1, #2); it writes the
// refusal and returns true.
func RefuseGitSSO(ctx *context.Context, owner *user_model.User, repo *repo_model.Repository) bool {
	r := ssoenforce.Refuse(ctx, ssoenforce.Request{Data: ctx.Data, Doer: ctx.Doer, OwnerID: owner.ID, Conceal: true, Repo: repo}) // slithub: BR-ORG-04-018
	if r == nil {
		return false
	}
	if r.Hidden { // slithub: BR-ORG-04-018
		ctx.PlainText(http.StatusNotFound, "Repository not found") // slithub: BR-ADMIN-08-010: one text with a missing owner
		return true
	}
	ctx.PlainText(r.Code, r.Message+" "+r.Link)
	return true
}

// RefusePublicPull applies the IP allow lists of owner to a Git pull over HTTP that is open without sign-in
// (BR-ORG-04-018, contract S47 4.13); without a Doer, Refuse decides on the address only. It writes the refusal and
// returns true.
func RefusePublicPull(ctx *context.Context, owner *user_model.User) bool {
	r := ssoenforce.Refuse(ctx, ssoenforce.Request{OwnerID: owner.ID})
	if r == nil {
		return false
	}
	ctx.PlainText(r.Code, r.Message)
	return true
}

// RefuseIdPOnlyEnrol answers 403 when one of the idp_only keys is on for the doer (BR-IAM-03-020 extra #5).
func RefuseIdPOnlyEnrol(ctx *context.Context, keys ...string) bool {
	for _, key := range keys {
		if slithub_signin.Refused(ctx, ctx.Doer, key) {
			ctx.HTTPError(http.StatusForbidden, ctx.Locale.TrString("slithub.idp_only.enrol_refused"))
			return true
		}
	}
	return false
}
