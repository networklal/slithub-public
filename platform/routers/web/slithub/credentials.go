// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"gitea.dev/models/db"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	"gitea.dev/modules/container"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_credential "gitea.dev/services/slithub/credential"
)

const (
	tplCredentials  templates.TplName = "slithub/admin/credentials"
	credentialsLink                   = "/-/admin/credentials"
)

// CredentialCount is one statistic of the inventory page.
type CredentialCount struct {
	Type    string
	Count   int64
	Capped  bool
	CapText int64
}

// CredentialSection is the table of one credential type on the inventory page.
type CredentialSection struct {
	Type    string
	Rows    []*slithub_credential_model.InventoryRow
	Total   int64
	ShowAll bool // more rows exist than the table shows
}

// Credentials renders the credential inventory (GET /-/admin/credentials, BR-IAM-06-027 #1).
func Credentials(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("slithub.credential.title")
	ctx.Data["PageIsAdminSlithubCredentials"] = true
	counts, capValue, err := slithub_credential.Counts(ctx, ctx.Doer)
	if err != nil {
		ctx.ServerError("slithub credential Counts", err)
		return
	}
	stats := make([]CredentialCount, 0, len(slithub_credential_model.InventoryTypes))
	for _, typ := range slithub_credential_model.InventoryTypes {
		stats = append(stats, CredentialCount{Type: typ, Count: counts[typ], Capped: counts[typ] > capValue, CapText: capValue})
	}
	ctx.Data["CredentialCounts"] = stats
	ctx.Data["InventoryTypes"] = slithub_credential_model.InventoryTypes
	ctx.Data["BulkTypes"] = slithub_credential_model.BulkTypes

	typ, owner := ctx.FormTrim("type"), ctx.FormTrim("owner")
	ctx.Data["FilterType"], ctx.Data["FilterOwner"] = typ, owner
	pageSize := setting.UI.Admin.UserPagingNum
	types := slithub_credential_model.InventoryTypes
	page := 1
	if typ != "" {
		types = []string{typ}
		page = max(ctx.FormInt("page"), 1)
	}
	var sections []CredentialSection
	for _, t := range types {
		rows, total, err := slithub_credential.List(ctx, ctx.Doer, slithub_credential.ListOptions{
			Type: t, Owner: owner, ListOptions: db.ListOptions{Page: page, PageSize: pageSize},
		})
		if errors.Is(err, util.ErrNotExist) {
			ctx.Flash.Error(ctx.Tr("slithub.credential.owner_unknown"), true)
			sections = nil
			break
		}
		if errors.Is(err, util.ErrUnprocessableContent) {
			ctx.Flash.Error(err.Error(), true)
			sections = nil
			break
		}
		if err != nil {
			ctx.ServerError("slithub credential List", err)
			return
		}
		sections = append(sections, CredentialSection{Type: t, Rows: rows, Total: total, ShowAll: typ == "" && total > int64(len(rows))})
		if typ != "" {
			pager := context.NewPagerBuilder(ctx).TotalCount(total).PerPageLimit(pageSize).CurPage(page).Build()
			pager.AddParamFromRequest(ctx.Req)
			ctx.Data["Page"] = pager
		}
	}
	ctx.Data["CredentialSections"] = sections
	ctx.HTML(http.StatusOK, tplCredentials)
}

// CredentialsExport serves the inventory as credentials.csv (GET /-/admin/credentials/export, BR-IAM-06-027 #2).
func CredentialsExport(ctx *context.Context) {
	start := func() {
		ctx.SetServeHeaders(context.ServeHeaderOptions{ContentType: "text/csv; charset=utf-8", Filename: "credentials.csv"})
	}
	if err := slithub_credential.WriteCSV(ctx, ctx.Doer, ctx.Resp, start); err != nil {
		ctx.ServerError("slithub credential WriteCSV", err)
	}
}

// credentialRefused flashes a refusal of the service and redirects to back; false for other errors.
func credentialRefused(ctx *context.Context, err error, back string) bool {
	if errors.Is(err, util.ErrUnprocessableContent) || errors.Is(err, util.ErrPermissionDenied) || errors.Is(err, util.ErrNotExist) {
		ctx.Flash.Error(err.Error())
		ctx.Redirect(back)
		return true
	}
	return false
}

// CredentialRevoke revokes a token or deletes a user SSH key (POST /-/admin/credentials/{type}/{id}/revoke,
// BR-IAM-06-027 #4, #5).
func CredentialRevoke(ctx *context.Context) {
	typ := ctx.PathParam("type")
	notified, err := slithub_credential.Revoke(ctx, ctx.Doer, typ, ctx.PathParamInt64("id"))
	if errors.Is(err, util.ErrNotExist) {
		ctx.NotFound(err)
		return
	}
	if err != nil {
		if !credentialRefused(ctx, err, setting.AppSubURL+credentialsLink) {
			ctx.ServerError("slithub credential Revoke", err)
		}
		return
	}
	switch {
	case typ == slithub_credential_model.TypeSSHKey && notified:
		ctx.Flash.Success(ctx.Tr("slithub.credential.key_deleted"))
	case typ == slithub_credential_model.TypeSSHKey:
		ctx.Flash.Warning(ctx.Tr("slithub.credential.key_deleted_unnotified"))
	case notified:
		ctx.Flash.Success(ctx.Tr("slithub.credential.revoked"))
	default:
		ctx.Flash.Warning(ctx.Tr("slithub.credential.revoked_unnotified"))
	}
	ctx.Redirect(setting.AppSubURL + credentialsLink)
}

// CredentialsBulkDelete queues a bulk deletion for one owner or all users (POST /-/admin/credentials/bulk_delete,
// BR-IAM-06-030).
func CredentialsBulkDelete(ctx *context.Context) {
	opts := slithub_credential.BulkOptions{Owner: ctx.FormTrim("owner"), AllUsers: ctx.FormBool("all_users")}
	if t := ctx.FormTrim("type"); t != "" {
		opts.Types = []string{t}
	}
	back := setting.AppSubURL + credentialsLink
	if err := slithub_credential.BulkDelete(ctx, ctx.Doer, opts); err != nil {
		if !credentialRefused(ctx, err, back) {
			ctx.ServerError("slithub credential BulkDelete", err)
		}
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.credential.bulk_queued"))
	ctx.Redirect(back)
}

// AdminUserCredentialsDelete queues the deletion of every token and SSH key of {userid}
// (POST /-/admin/users/{userid}/slithub/credentials/delete, BR-IAM-06-030).
func AdminUserCredentialsDelete(ctx *context.Context) {
	u := adminUser(ctx)
	if u == nil {
		return
	}
	back := setting.AppSubURL + "/-/admin/users/" + strconv.FormatInt(u.ID, 10)
	if err := slithub_credential.BulkDelete(ctx, ctx.Doer, slithub_credential.BulkOptions{Owner: u.Name}); err != nil {
		if !credentialRefused(ctx, err, back) {
			ctx.ServerError("slithub credential BulkDelete", err)
		}
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.credential.bulk_queued"))
	ctx.Redirect(back)
}

// LockedUsersData puts the IDs of locked accounts on the admin user list, for the unlock link (BR-IAM-06-016 #1).
func LockedUsersData(ctx *context.Context) {
	ids, err := slithub_signin_model.LockedUserIDs(ctx, time.Now().Unix())
	if err != nil {
		ctx.ServerError("slithub LockedUserIDs", err)
		return
	}
	ctx.Data["SlithubLockedUsers"] = container.SetOf(ids...)
}
