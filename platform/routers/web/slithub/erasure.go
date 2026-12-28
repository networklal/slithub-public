// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	slithub_erasure "gitea.dev/services/slithub/erasure"
)

const (
	tplErasures templates.TplName = "slithub/admin/erasures"
	tplErasure  templates.TplName = "slithub/admin/erasure"
)

// ErasureForm is the submit form of /-/admin/erasures (C2 section 5).
type ErasureForm struct {
	middleware.FormDefaultValidator
	User                string `binding:"MaxSize(255)"`
	Kind                string `binding:"MaxSize(16)"`
	DeleteContributions bool
	ServiceType         string `binding:"MaxSize(32)"`
	OriginalHost        string `binding:"MaxSize(255)"`
	OriginalAuthorID    string `binding:"MaxSize(32)"`
}

// flashErasureError flashes a refusal or a permission error and redirects; false when err is nil.
func flashErasureError(ctx *context.Context, err error, redirect string) bool {
	switch {
	case err == nil:
		return false
	case slithub_erasure.IsRefusal(err):
		ctx.Flash.Error(ErasureRefusalText(ctx, err))
	case errors.Is(err, util.ErrPermissionDenied):
		ctx.Flash.Error(ctx.Tr("error.not_found"))
	default:
		ctx.ServerError("slithub erasure", err)
		return true
	}
	ctx.Redirect(redirect)
	return true
}

// ErasureRefusalText is the translated text of an erasure refusal (X4-18): its rule, or "not found" for a 404
// without a rule; other errors keep their text.
func ErasureRefusalText(ctx *context.Context, err error) string {
	var r *slithub_erasure.Refusal
	switch {
	case !errors.As(err, &r):
		return err.Error()
	case r.Rule != "":
		return ctx.Locale.TrString("slithub.erasure.refused", r.Rule)
	case r.Status == http.StatusNotFound:
		return ctx.Locale.TrString("slithub.erasure.not_found")
	}
	return r.Error()
}

// erasureSubject resolves the subject field (X4-12): "#<digits>" is a user ID, any other value a login.
func erasureSubject(ctx *context.Context, v string) (int64, bool) {
	if idText, isID := strings.CutPrefix(v, "#"); isID {
		id, err := strconv.ParseInt(idText, 10, 64)
		if err != nil {
			return 0, false
		}
		u, err := user_model.GetUserByID(ctx, id)
		if err != nil {
			return 0, false
		}
		return u.ID, true
	}
	u, err := user_model.GetUserByName(ctx, v)
	if err != nil {
		return 0, false
	}
	return u.ID, true
}

// Erasures lists the requests and shows the submit form.
func Erasures(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("slithub.erasure.title")
	ctx.Data["PageIsAdminSlithubErasures"] = true
	page := max(ctx.FormInt("page"), 1)
	list, total, err := slithub_erasure.List(ctx, ctx.Doer, db.ListOptions{Page: page, PageSize: setting.UI.Admin.UserPagingNum})
	if err != nil {
		ctx.ServerError("List", err)
		return
	}
	ctx.Data["Erasures"] = list
	ctx.Data["Page"] = context.NewPagerBuilder(ctx).TotalCount(total).PerPageLimit(setting.UI.Admin.UserPagingNum).CurPage(page).Build()
	ctx.HTML(http.StatusOK, tplErasures)
}

// ErasuresPost submits a request and shows its report.
func ErasuresPost(ctx *context.Context) {
	link := setting.AppSubURL + "/-/admin/erasures"
	form := web.GetForm[*ErasureForm](ctx)
	opts := slithub_erasure.SubmitOptions{Kind: form.Kind, DeleteContributions: form.DeleteContributions}
	if form.ServiceType != "" || form.OriginalHost != "" || form.OriginalAuthorID != "" {
		id, err := strconv.ParseInt(strings.TrimSpace(form.OriginalAuthorID), 10, 64)
		if err != nil {
			id = 0 // refused by check 2
		}
		opts.Imported, opts.ServiceType, opts.OriginalHost, opts.OriginalAuthorID = true, form.ServiceType, form.OriginalHost, id
	} else if v := strings.TrimSpace(form.User); v != "" {
		id, ok := erasureSubject(ctx, v)
		if !ok {
			ctx.Flash.Error(ctx.Tr("slithub.erasure.user_not_found"))
			ctx.Redirect(link)
			return
		}
		opts.UserID = id
	}
	r, err := slithub_erasure.Submit(ctx, ctx.Doer, opts)
	if flashErasureError(ctx, err, link) {
		return
	}
	ctx.Redirect(link + "/" + strconv.FormatInt(r.ID, 10))
}

// Erasure shows one request's report.
func Erasure(ctx *context.Context) {
	r, err := slithub_erasure.Get(ctx, ctx.Doer, ctx.PathParamInt64("id"))
	if err != nil {
		if slithub_erasure.IsRefusal(err) {
			ctx.NotFound(err)
			return
		}
		ctx.ServerError("Get", err)
		return
	}
	ctx.Data["Title"] = ctx.Tr("slithub.erasure.report")
	ctx.Data["PageIsAdminSlithubErasures"] = true
	ctx.Data["Erasure"] = slithub_erasure.ToAPI(r)
	if r.UserID > 0 {
		if u, err := user_model.GetUserByID(ctx, r.UserID); err == nil {
			ctx.Data["SlithubErasureLogin"] = u.Name
		}
	}
	ctx.HTML(http.StatusOK, tplErasure)
}

// ErasureCancel cancels a pending or failed request.
func ErasureCancel(ctx *context.Context) {
	link := setting.AppSubURL + "/-/admin/erasures/" + strconv.FormatInt(ctx.PathParamInt64("id"), 10)
	_, err := slithub_erasure.Cancel(ctx, ctx.Doer, ctx.PathParamInt64("id"))
	if flashErasureError(ctx, err, link) {
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.erasure.cancelled"))
	ctx.Redirect(link)
}
