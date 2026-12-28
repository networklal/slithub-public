// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	"gitea.dev/models/db"
	slithub_secalert_model "gitea.dev/models/slithub/secalert"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_secalert "gitea.dev/services/slithub/secalert"
)

// repository Security pages (contract S37 section 5, BR-IAM-04-003, BR-IAM-04-009)

const (
	tplSecurity     templates.TplName = "slithub/repo/security"
	tplSecretAlerts templates.TplName = "slithub/repo/secret_alerts"
)

// securityPage sets the common data and answers 403 with the refusal text at LevelNone; ok is false when it wrote.
func securityPage(ctx *context.Context, tpl templates.TplName) (slithub_secalert_model.Level, bool) {
	ctx.Data["PageIsSlithubSecurity"] = true
	ctx.Data["Title"] = ctx.Locale.TrString("slithub.security.title")
	l, err := slithub_secalert.Level(ctx, ctx.Doer, ctx.Repo.Repository, ctx.Repo.Permission)
	if err != nil {
		ctx.ServerError("slithub security level", err)
		return l, false
	}
	if l == slithub_secalert_model.LevelNone {
		msg, _ := util.ErrorUnwrapForUser(slithub_secalert.ErrRole)
		ctx.Data["SlithubSecurityRefusal"] = msg
		ctx.HTML(http.StatusForbidden, tpl)
		return l, false
	}
	ctx.Data["SlithubSecurityManage"] = l == slithub_secalert_model.LevelManage
	return l, true
}

// RepoSecurity renders the Security page: the link to the secret alerts, the settings form and the phase-3 note.
func RepoSecurity(ctx *context.Context) {
	if _, ok := securityPage(ctx, tplSecurity); !ok {
		return
	}
	s, err := slithub_secalert.GetSettings(ctx, ctx.Doer, ctx.Repo.Repository, ctx.Repo.Permission)
	if err != nil {
		ctx.ServerError("slithub security settings", err)
		return
	}
	ctx.Data["SlithubSecretScanning"] = s.SecretScanning
	ctx.HTML(http.StatusOK, tplSecurity)
}

// RepoSecretAlerts renders the alerts the viewer may see.
func RepoSecretAlerts(ctx *context.Context) {
	if _, ok := securityPage(ctx, tplSecretAlerts); !ok {
		return
	}
	page := max(ctx.FormInt("page"), 1)
	size := setting.UI.IssuePagingNum
	alerts, total, err := slithub_secalert.List(ctx, ctx.Doer, ctx.Repo.Repository, ctx.Repo.Permission, "", db.ListOptions{Page: page, PageSize: size})
	if err != nil {
		ctx.ServerError("slithub secret alerts", err)
		return
	}
	ctx.Data["SlithubSecretAlerts"] = alerts
	ctx.Data["SlithubAlertStates"] = slithub_secalert_model.States
	ctx.Data["Page"] = context.NewPagerBuilder(ctx).TotalCount(total).PerPageLimit(size).CurPage(page).Build()
	ctx.HTML(http.StatusOK, tplSecretAlerts)
}

func securityRefusal(ctx *context.Context, err error, back string) {
	if msg, _ := util.ErrorUnwrapForUser(err); msg != "" {
		ctx.Flash.Error(msg)
		ctx.Redirect(back)
		return
	}
	ctx.ServerError("slithub security", err)
}

// RepoSecretAlertPost changes the state of an alert.
func RepoSecretAlertPost(ctx *context.Context) {
	back := ctx.Repo.RepoLink + "/security/secret_alerts"
	if _, err := slithub_secalert.SetState(ctx, ctx.Doer, ctx.Repo.Repository, ctx.Repo.Permission, ctx.PathParamInt64("id"), ctx.FormString("state")); err != nil {
		securityRefusal(ctx, err, back)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.security.saved"))
	ctx.Redirect(back)
}

// RepoSecuritySettingsPost changes the security settings.
func RepoSecuritySettingsPost(ctx *context.Context) {
	back := ctx.Repo.RepoLink + "/security"
	on := ctx.FormBool("secret_scanning")
	if _, err := slithub_secalert.SetSettings(ctx, ctx.Doer, ctx.Repo.Repository, ctx.Repo.Permission, &on); err != nil {
		securityRefusal(ctx, err, back)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.security.saved"))
	ctx.Redirect(back)
}
