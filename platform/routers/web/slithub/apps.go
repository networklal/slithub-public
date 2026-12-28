// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	apps_model "gitea.dev/models/slithub/apps"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
	slithub_apps "gitea.dev/services/slithub/apps"
	slithub_setting "gitea.dev/services/slithub/setting"
)

const (
	tplOrgApps        templates.TplName = "slithub/org/apps"
	tplOrgAppRequests templates.TplName = "slithub/org/app_requests"
)

// appFlash flashes a refusal of the apps service; false when it was an internal error (already answered).
func appFlash(ctx *context.Context, err error, what string) bool {
	if e, ok := slithub_apps.AsError(err); ok {
		ctx.Flash.Error(e.Msg)
		return true
	}
	return flashRefusal(ctx, err, what)
}

func orgAppsFilter(ctx *context.Context) slithub_apps.Filter {
	return slithub_apps.FilterOf(slithub_apps.Account{User: ctx.Org.Organization.AsUser()})
}

// OrgApps renders the organisation settings page "Installed apps" with the install controls (BR-API-04-005).
func OrgApps(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("slithub.apps.installed_title")
	ctx.Data["PageIsOrgSettings"] = true
	ctx.Data["PageIsSlithubOrgApps"] = true
	insts, err := slithub_apps.ListInstallations(ctx, ctx.Doer, orgAppsFilter(ctx), 0)
	if err != nil {
		if appFlash(ctx, err, "slithub ListInstallations") {
			ctx.Redirect(ctx.Org.OrgLink + "/settings")
		}
		return
	}
	names := map[int64]string{}
	for _, i := range insts {
		if app, err := apps_model.GetApp(ctx, i.AppID); err == nil && app != nil {
			names[i.AppID] = app.Name
		}
	}
	scope := slithub_setting.ScopeOfOrg(ctx.Org.Organization.AsUser())
	ctx.Data["SlithubInstallations"] = insts
	ctx.Data["SlithubAppNames"] = names
	ctx.Data["SlithubInstallApproval"] = registry.Bool(registry.KeyAppsInstallApproval, scope)
	ctx.Data["SlithubWhoMayRequest"] = registry.String(registry.KeyAppsWhoMayRequest, scope)
	ctx.Data["SlithubWhoOptions"] = []string{registry.AppsRequestMembers, registry.AppsRequestRepoAdmins, registry.AppsRequestNobody}
	ctx.HTML(http.StatusOK, tplOrgApps)
}

// OrgAppsPost saves "require owner approval" and "who may request apps" at the organisation scope (F3 SetMany,
// setting_set events); the settings group already requires an owner.
func OrgAppsPost(ctx *context.Context) {
	link := ctx.Org.OrgLink + "/settings/apps"
	who := ctx.FormString("who_may_request")
	if who == "" {
		who = registry.AppsRequestMembers
	}
	if e, ok := registry.Lookup(registry.KeyAppsWhoMayRequest); ok {
		if _, err := registry.Validate(e, registry.ScopeOrg, who); err != nil {
			ctx.Flash.Error(err.Error())
			ctx.Redirect(link)
			return
		}
	}
	values := map[string]any{registry.KeyAppsInstallApproval: ctx.FormBool("install_approval"), registry.KeyAppsWhoMayRequest: who}
	if err := slithub_setting.SetMany(ctx, ctx.Doer, slithub_setting.ScopeOfOrg(ctx.Org.Organization.AsUser()), values); err != nil {
		if !appFlash(ctx, err, "slithub SetMany") {
			return
		}
	} else {
		ctx.Flash.Success(ctx.Tr("slithub.apps.saved"))
	}
	ctx.Redirect(link)
}

// OrgAppPermissionsApprove activates the updated permissions of an installation (BR-API-04-005 #5).
func OrgAppPermissionsApprove(ctx *context.Context) {
	if _, err := slithub_apps.ApprovePermissions(ctx, ctx.Doer, orgAppsFilter(ctx), ctx.PathParamInt64("id")); err != nil {
		if !appFlash(ctx, err, "slithub ApprovePermissions") {
			return
		}
	} else {
		ctx.Flash.Success(ctx.Tr("slithub.apps.permissions_approved"))
	}
	ctx.Redirect(ctx.Org.OrgLink + "/settings/apps")
}

// OrgAppRequests renders the organisation settings page "App requests" (BR-API-04-005 #2).
func OrgAppRequests(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("slithub.apps.requests_title")
	ctx.Data["PageIsOrgSettings"] = true
	ctx.Data["PageIsSlithubOrgAppRequests"] = true
	reqs, _, err := slithub_apps.ListRequests(ctx, ctx.Doer, ctx.Org.Organization.AsUser(), apps_model.NoPaging)
	if err != nil {
		if appFlash(ctx, err, "slithub ListRequests") {
			ctx.Redirect(ctx.Org.OrgLink + "/settings")
		}
		return
	}
	pending := reqs[:0]
	for _, r := range reqs {
		if r.Status == apps_model.StatusPending {
			pending = append(pending, r)
		}
	}
	ctx.Data["SlithubAppRequests"] = pending
	ctx.HTML(http.StatusOK, tplOrgAppRequests)
}

func decideRequest(ctx *context.Context, approve bool) {
	_, err := slithub_apps.Decide(ctx, ctx.Doer, ctx.Org.Organization.AsUser(), ctx.PathParamInt64("id"), approve)
	switch {
	case err != nil:
		if !appFlash(ctx, err, "slithub Decide") {
			return
		}
	case approve:
		ctx.Flash.Success(ctx.Tr("slithub.apps.request_approved"))
	default:
		ctx.Flash.Success(ctx.Tr("slithub.apps.request_denied"))
	}
	ctx.Redirect(ctx.Org.OrgLink + "/settings/app_requests")
}

// OrgAppRequestApprove approves an install request; the app is installed (BR-API-04-005 #3).
func OrgAppRequestApprove(ctx *context.Context) { decideRequest(ctx, true) }

// OrgAppRequestDeny denies an install request (BR-API-04-005 #4).
func OrgAppRequestDeny(ctx *context.Context) { decideRequest(ctx, false) }
